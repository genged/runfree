import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { crc32, deflateRawSync } from "node:zlib";

import { afterEach, describe, expect, test } from "vitest";

import { parseVmPartsManifest } from "../packages/cli/src/vm/assets.ts";
import { PROXY_VM_PATHS } from "../packages/runtime-contracts/src/vm-control.ts";
import { OAUTH_DISK_BYTES } from "../packages/cli/src/vm/projectd/oauth-disk.ts";
import {
  builderCreateArgv,
  darwinArm64DockerBuildArgv,
  dockerBuildArgv,
  type Fetcher,
  fetchCheckedBunRuntime,
  fetchCheckedDeb,
  fetchCheckedRustStd,
  preflightDarwinArm64Parts,
  preflightVmParts,
  proxyBinaryBuildArgv,
  VM_FETCH_STAGES,
} from "./build-vm-parts.ts";
import {
  assertOfflineDockerfile,
  checkDarwinArm64KernelConfig,
  checkKernelConfig,
  checkVmPartsFolder,
  DARWIN_ARM64_KERNEL_OPTIONS,
  DARWIN_ARM64_SHIPPED_PACKAGE_ROLES,
  parseDarwinArm64Inputs,
  dockerfileStages,
  kernelConfigMember,
  proxyBinaryDockerfile,
  proxyBinaryDockerfileLinuxArm64,
  PROXY_BINARY_ARM64_TARGET,
  PROXY_FETCH_STAGE,
  readDebDataMember,
  readZipMember,
  VM_SHIPPED_PACKAGE_ROLES,
  parseProxyBuildLabel,
  parseSha256Sums,
  PROXY_BUILD_FILE,
  parseVmPartInputs,
  recordVmPartsFolder,
  renderManifestModule,
  renderSha256Sums,
  VM_DEB_ROLES,
} from "./vm-parts.ts";

const repoRoot = path.resolve(new URL("..", import.meta.url).pathname);
const lockText = fs.readFileSync(path.join(repoRoot, "packages/agent-runtime/runtime-inputs.lock.json"), "utf8");
const lock = () => JSON.parse(lockText) as { vm: Record<string, any> } & Record<string, unknown>;

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});
function tmp(): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "rf-vm-parts-"));
  dirs.push(d);
  return d;
}
const sha = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");

describe("VM part inputs in runtime-inputs.lock.json", () => {
  test("the committed lock parses, with every deb from the Ubuntu archive pool", () => {
    const inputs = parseVmPartInputs(lock());
    expect(inputs.kernelRelease).toMatch(/^\d+\.\d+\.\d+-\d+-generic$/);
    expect(Object.keys(inputs.debs).sort()).toEqual([...VM_DEB_ROLES].sort());
    for (const deb of Object.values(inputs.debs)) expect(deb.url).toMatch(/^https:\/\/snapshot\.ubuntu\.com\/ubuntu\/\d{8}T\d{6}Z\/pool\//);
    expect(inputs.debs.virtiofsd.version).toBe("1.10.0-1ubuntu0.1");
  });

  const refusals: Array<[string, (l: ReturnType<typeof lock>) => void, RegExp]> = [
    ["no vm section", (l) => delete (l as Record<string, unknown>).vm, /missing vm/],
    ["a rust image without a digest", (l) => (l.vm.images.rust.ref = "rust:1.100.0-alpine3.24"), /official rust/],
    ["a rust image from another registry", (l) => (l.vm.images.rust.ref = `ghcr.io/x/rust:1.100.0-alpine3.24@sha256:${"a".repeat(64)}`), /official rust/],
    ["a buildkit image without a digest", (l) => (l.vm.images.buildkit.ref = "moby/buildkit:v0.34.2"), /official moby\/buildkit/],
    ["a buildkit image from another repository", (l) => (l.vm.images.buildkit.ref = `docker.io/evil/buildkit:v0.34.2@sha256:${"a".repeat(64)}`), /official moby\/buildkit/],
    ["no buildkit image", (l) => delete l.vm.images.buildkit, /missing vm.images.buildkit/],
    ["a non-24.04 ubuntu image", (l) => (l.vm.images.ubuntu.ref = `ubuntu:26.04@sha256:${"a".repeat(64)}`), /ubuntu:24.04/],
    ["the live archive", (l) => (l.vm.ubuntuArchive.url = "https://archive.ubuntu.com/ubuntu"), /must be https:\/\/snapshot.ubuntu.com\/ubuntu/],
    ["an http snapshot", (l) => (l.vm.ubuntuArchive.url = l.vm.ubuntuArchive.url.replace("https", "http")), /must be https:\/\/snapshot/],
    ["a snapshot without a date", (l) => (l.vm.ubuntuArchive.url = "https://snapshot.ubuntu.com/ubuntu"), /must be https:\/\/snapshot/],
    ["a mirror archive", (l) => (l.vm.ubuntuArchive.url = "https://mirror.example/ubuntu"), /must be https:\/\/snapshot/],
    ["a proposed suite", (l) => l.vm.ubuntuArchive.suites.push("noble-proposed"), /suites must be noble noble-updates noble-security/],
    ["a missing role", (l) => delete l.vm.debs.zstd, /missing vm.debs.zstd/],
    ["no pinned setpriv for the proxy image", (l) => delete l.vm.debs.utilLinux, /missing vm.debs.utilLinux/],
    ["no pinned mksquashfs", (l) => delete l.vm.debs.squashfsTools, /missing vm.debs.squashfsTools/],
    ["another package as setpriv's source", (l) => (l.vm.debs.utilLinux.package = "util-linux-extra"), /must be util-linux/],
    ["a proxy Bun image without a digest", (l) => ((l as any).images.bun.ref = "oven/bun:1.4.4-slim"), /images.bun.ref must be an official oven\/bun/],
    ["a proxy Bun image from another repository", (l) => ((l as any).images.bun.ref = `evil/bun:1.4.4-slim@sha256:${"a".repeat(64)}`), /images.bun.ref must be an official oven\/bun/],
    ["an extra role", (l) => (l.vm.debs.extra = l.vm.debs.zstd), /unexpected vm.debs.extra/],
    ["an extra deb field", (l) => (l.vm.debs.zstd.url = "https://evil.example/x.deb"), /unexpected vm.debs.zstd.url/],
    ["a short sha256", (l) => (l.vm.debs.libc6.sha256 = "a".repeat(63)), /64-character/],
    ["an upper-case sha256", (l) => (l.vm.debs.libc6.sha256 = "A".repeat(64)), /64-character/],
    ["another package in a fixed role", (l) => (l.vm.debs.busybox.package = "busybox"), /must be busybox-static/],
    ["a pool file of another package", (l) => (l.vm.debs.libc6.filename = l.vm.debs.libgccS1.filename), /archive pool file of libc6/],
    ["a pool file of another version", (l) => (l.vm.debs.libc6.version = "2.39-0ubuntu8.11"), /archive pool file of libc6/],
    ["a filename escaping the pool", (l) => (l.vm.debs.libc6.filename = "../../libc6_2.39-0ubuntu8.12_amd64.deb"), /archive pool file/],
    ["an arm64 deb", (l) => (l.vm.debs.libc6.filename = l.vm.debs.libc6.filename.replace("_amd64", "_arm64")), /archive pool file/],
    ["kernel modules of another ABI", (l) => {
      l.vm.debs.kernelModules.package = "linux-modules-6.8.0-150-generic";
      l.vm.debs.kernelModules.filename = l.vm.debs.kernelModules.filename.replace(/linux-modules-[0-9.]+-[0-9]+-generic/, "linux-modules-6.8.0-150-generic");
    }, /same kernel ABI/],
    ["a non-generic kernel flavour", (l) => (l.vm.debs.kernelImage.package = "linux-image-6.8.0-151-lowlatency"), /linux-image-<abi>-generic/],
    ["a virtiofsd newer than 1.10", (l) => {
      l.vm.debs.virtiofsd.version = "1.11.0-1";
      l.vm.debs.virtiofsd.filename = "pool/universe/r/rust-virtiofsd/virtiofsd_1.11.0-1_amd64.deb";
    }, /Ubuntu revision of 1.10.0/],
  ];
  test.each(refusals)("%s is refused", (_label, change, message) => {
    const l = lock();
    change(l);
    expect(() => parseVmPartInputs(l)).toThrow(message);
  });

  test("the Docker build gets every input from the lock and builds for x86_64", () => {
    const inputs = parseVmPartInputs(lock());
    const argv = dockerBuildArgv(inputs, "/ctx", "/out", true);
    const builder = `runfree-vm-parts-${lock().vm.images.buildkit.ref.split("@sha256:")[1].slice(0, 16)}`;
    expect(argv).toEqual([
      "buildx",
      "build",
      "--builder",
      builder,
      "--platform",
      "linux/amd64",
      "--no-cache",
      "--build-arg",
      `RUNFREE_VM_RUST_IMAGE=${lock().vm.images.rust.ref}`,
      "--build-arg",
      `RUNFREE_VM_UBUNTU_IMAGE=${lock().vm.images.ubuntu.ref}`,
      "--build-arg",
      `RUNFREE_VM_KERNEL_RELEASE=${inputs.kernelRelease}`,
      "--target",
      "parts",
      "--output",
      "type=local,dest=/out",
      "/ctx",
    ]);
  });

  test("the builder is the pinned official BuildKit image, one builder per digest (review F7)", () => {
    const inputs = parseVmPartInputs(lock());
    const builder = `runfree-vm-parts-${lock().vm.images.buildkit.ref.split("@sha256:")[1].slice(0, 16)}`;
    expect(builderCreateArgv(inputs)).toEqual(["buildx", "create", "--name", builder, "--driver", "docker-container", "--driver-opt", `image=${lock().vm.images.buildkit.ref}`, "--bootstrap"]);
    const other = parseVmPartInputs({ ...lock(), vm: { ...lock().vm, images: { ...lock().vm.images, buildkit: { ref: `moby/buildkit:v0.34.2@sha256:${"b".repeat(64)}` } } } });
    expect(builderCreateArgv(other)[3]).not.toBe(builder);
  });
});

describe("pinned deb download", () => {
  const deb = () => ({ ...parseVmPartInputs(lock()).debs.busybox, sha256: sha("good deb") });
  const serve = (body: string, status = 200): Fetcher & { urls: string[] } => {
    const f = Object.assign(
      async (url: string) => {
        f.urls.push(url);
        return { ok: status === 200, status, arrayBuffer: async () => new Uint8Array(Buffer.from(body)).buffer };
      },
      { urls: [] as string[] },
    );
    return f;
  };

  test("a download whose sha256 differs from the lock is refused before anything is written", async () => {
    const cache = path.join(tmp(), "cache");
    await expect(fetchCheckedDeb(deb(), cache, serve("evil deb"))).rejects.toThrow(/sha256 mismatch for busybox-static.*nothing was written/);
    expect(fs.existsSync(cache)).toBe(false);
  });

  test("an HTTP error is refused before anything is written", async () => {
    const cache = path.join(tmp(), "cache");
    await expect(fetchCheckedDeb(deb(), cache, serve("", 404))).rejects.toThrow(/HTTP 404/);
    expect(fs.existsSync(cache)).toBe(false);
  });

  test("a checked download is cached; a corrupted cache entry is fetched again", async () => {
    const cache = path.join(tmp(), "cache");
    const first = serve("good deb");
    const file = await fetchCheckedDeb(deb(), cache, first);
    expect(first.urls).toEqual([deb().url]);
    const again = serve("good deb");
    expect(await fetchCheckedDeb(deb(), cache, again)).toBe(file);
    expect(again.urls).toEqual([]);
    fs.writeFileSync(file, "bit rot");
    const third = serve("good deb");
    await fetchCheckedDeb(deb(), cache, third);
    expect(third.urls).toHaveLength(1);
    expect(fs.readFileSync(file, "utf8")).toBe("good deb");
  });

  test("a cache entry that is a link is refused", async () => {
    const cache = path.join(tmp(), "cache");
    fs.mkdirSync(cache);
    fs.symlinkSync("/etc/passwd", path.join(cache, `${deb().sha256}.deb`));
    await expect(fetchCheckedDeb(deb(), cache, serve("good deb"))).rejects.toThrow(/not a regular file/);
  });
});

describe("parts folder, SHA256SUMS and the compiled-in manifest", () => {
  const FILES: Record<string, string> = {
    rfconfine: "r",
    vmlinuz: "k",
    "agent-initrd.cpio.gz": "i",
    "converter-initrd.cpio.gz": "ci",
    "proxy.squashfs": "px",
    "virtiofsd/lib64/ld-linux-x86-64.so.2": "ld",
    "virtiofsd/lib/x86_64-linux-gnu/libc.so.6": "c",
    "virtiofsd/usr/libexec/virtiofsd": "v",
  };
  function folder(): string {
    const dir = path.join(tmp(), "parts");
    for (const [name, content] of Object.entries(FILES)) {
      fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      fs.writeFileSync(path.join(dir, name), content);
    }
    fs.writeFileSync(path.join(dir, "SHA256SUMS"), renderSha256Sums(recordVmPartsFolder(dir, "0.7.0")));
    return dir;
  }

  test("record → SHA256SUMS → check round-trips, and the module holds the same manifest", () => {
    const dir = folder();
    const manifest = checkVmPartsFolder(dir, "0.7.0");
    expect(manifest.parts.vmlinuz).toBe(sha("k"));
    expect(Object.keys(manifest.parts)).toEqual(Object.keys(FILES).sort());
    const module = renderManifestModule(manifest);
    const json = module.slice(module.indexOf("= ") + 2, module.lastIndexOf(";"));
    expect(parseVmPartsManifest(JSON.parse(json), "module")).toEqual(manifest);
    expect(renderManifestModule(null)).toContain("VM_PARTS_MANIFEST: VmPartsManifest | null = null;");
  });

  const drift: Array<[string, (dir: string) => void, RegExp]> = [
    ["a changed part", (d) => fs.writeFileSync(path.join(d, "vmlinuz"), "K"), /changed vmlinuz/],
    ["a missing part", (d) => fs.rmSync(path.join(d, "rfconfine")), /missing (required part )?rfconfine/],
    ["an unlisted file", (d) => fs.writeFileSync(path.join(d, "virtiofsd/lib/x86_64-linux-gnu/libevil.so"), "x"), /not listed virtiofsd\/lib\/x86_64-linux-gnu\/libevil.so/],
    ["a link", (d) => fs.symlinkSync("/etc/passwd", path.join(d, "passwd")), /link or special file: passwd/],
    ["a linked folder", (d) => {
      fs.renameSync(path.join(d, "virtiofsd/usr"), path.join(d, "..", "usr"));
      fs.symlinkSync(path.join(d, "..", "usr"), path.join(d, "virtiofsd/usr"));
    }, /link or special file: virtiofsd\/usr/],
    ["a duplicated listing line", (d) => fs.appendFileSync(path.join(d, "SHA256SUMS"), `${sha("k")}  vmlinuz\n`), /listed twice/],
    ["a malformed listing line", (d) => fs.appendFileSync(path.join(d, "SHA256SUMS"), "nonsense\n"), /malformed line/],
    ["a listing without its last newline", (d) => fs.writeFileSync(path.join(d, "SHA256SUMS"), fs.readFileSync(path.join(d, "SHA256SUMS"), "utf8").trimEnd()), /end with a newline/],
    ["a missing listing", (d) => fs.rmSync(path.join(d, "SHA256SUMS")), /no SHA256SUMS/],
  ];
  test.each(drift)("%s is refused (release staging refuses a drift)", (_label, change, message) => {
    const dir = folder();
    change(dir);
    expect(() => checkVmPartsFolder(dir, "0.7.0")).toThrow(message);
  });

  test("a listing that escapes the folder is refused", () => {
    expect(() => parseSha256Sums(`${sha("x")}  ../bin/runfree\n`, "0.7.0", "SHA256SUMS")).toThrow(/bad part name/);
  });
});

describe("parts Dockerfile (review S6)", () => {
  const dockerfile = fs.readFileSync(path.join(repoRoot, "packages/vm-runtime/Dockerfile"), "utf8");
  // Joins continuation lines so each instruction is one entry.
  const instructions = dockerfile
    .replace(/\\\n/g, " ")
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l !== "" && !l.startsWith("#"));
  const stages = (() => {
    const out: Array<{ name: string; from: string; runs: string[] }> = [];
    for (const i of instructions) {
      const from = /^FROM\s+(\S+)(?:\s+AS\s+(\S+))?$/i.exec(i);
      if (from) out.push({ from: from[1] as string, name: from[2] ?? "", runs: [] });
      else if (/^RUN\s/i.test(i)) out.at(-1)?.runs.push(i);
    }
    return out;
  })();

  test("only the vendor stage runs with network; every other RUN has --network=none", () => {
    expect(stages.map((s) => s.name)).toEqual([
      "vendor", "rust", "assemble", "parts",
      "rust-arm64", "proxy-tree-darwin-arm64", "proxy-check-darwin-arm64",
      "converter-tree-darwin-arm64", "converter-check-darwin-arm64", "assemble-darwin-arm64", "parts-darwin-arm64",
      "test-tools-arm64", "test-image-build-darwin-arm64", "test-image-darwin-arm64",
    ]);
    const vendor = stages.find((s) => s.name === "vendor");
    expect(vendor?.runs).toEqual(["RUN cargo vendor --locked --versioned-dirs /vendor > /cargo-vendor.toml"]);
    const later = stages.filter((s) => s.name !== "vendor").flatMap((s) => s.runs);
    expect(later.length).toBeGreaterThan(0);
    for (const run of later) expect(run).toMatch(/^RUN --network=none /);
  });

  test("compiles offline from the lock, from pinned images only, with no unpinned frontend", () => {
    expect(dockerfile).toMatch(/cargo build --release --locked --offline --target x86_64-unknown-linux-musl /);
    expect(dockerfile).not.toMatch(/^# syntax=/m);
    expect(dockerfile).not.toMatch(/\b(apt-get|apt|apk add|curl|wget|ADD)\b\s/);
    // A stage starts from a pinned image, from scratch, or from an earlier stage of this file (pinned through it).
    const earlier: string[] = [];
    for (const s of stages) {
      expect(["${RUNFREE_VM_RUST_IMAGE}", "${RUNFREE_VM_UBUNTU_IMAGE}", "scratch", ...earlier], s.name).toContain(s.from);
      earlier.push(s.name);
    }
  });

  test("the agent initramfs starts the real bridge CLI, which finds its ports by name", () => {
    const init = fs.readFileSync(path.join(repoRoot, "packages/vm-runtime/initramfs/agent/agent-init.sh"), "utf8");
    expect(init).toMatch(/^exec \/run\/rf\/vsockbridge agent$/m);
    expect(init).not.toMatch(/vsockbridge guest/);
    const main = fs.readFileSync(path.join(repoRoot, "packages/vm-runtime/crates/vsockbridge/src/main.rs"), "utf8");
    expect(main).toMatch(/"\/sys\/class\/virtio-ports"/);
    expect(main).toMatch(/Some\(r @ \("agent" \| "converter" \| "proxy"\)\)/);
  });

  test("the initramfs cpio is sorted, mtime 0, owner 0:0, renumbered, and gzip -n", () => {
    const cpio = instructions.find((i) => i.includes("cpio -o"));
    expect(cpio).toMatch(/touch -h -d @0/);
    expect(cpio).toMatch(/LC_ALL=C sort/);
    expect(cpio).toMatch(/cpio -o -H newc --reproducible --owner=0:0/);
    expect(cpio).toMatch(/gzip -9 -n/);
  });
});

// --- WP2.8: the proxy VM image (VM-PX-1, VM-PX-11, D2, D32, review S6) -----

const vmDockerfile = fs.readFileSync(path.join(repoRoot, "packages/vm-runtime/Dockerfile"), "utf8");
const proxyDockerfile = fs.readFileSync(path.join(repoRoot, "packages/proxy/Dockerfile"), "utf8");

/** A minimal `.deb`: an ar archive whose `data.tar` holds `files` (ustar, regular files). */
function fakeDeb(files: Record<string, string>, dataName = "data.tar"): Buffer {
  const tarEntry = (name: string, body: Buffer): Buffer => {
    const h = Buffer.alloc(512);
    h.write(name, 0, 100, "latin1");
    h.write("0000644\0", 100, "latin1");
    h.write("0000000\0", 108, "latin1");
    h.write("0000000\0", 116, "latin1");
    h.write(`${body.length.toString(8).padStart(11, "0")}\0`, 124, "latin1");
    h.write("00000000000\0", 136, "latin1");
    h.write("        ", 148, "latin1");
    h.write("0", 156, "latin1");
    h.write("ustar\0", 257, "latin1");
    h.write("00", 263, "latin1");
    const sum = h.reduce((a, b) => a + b, 0);
    h.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, "latin1");
    return Buffer.concat([h, body, Buffer.alloc((512 - (body.length % 512)) % 512)]);
  };
  const tar = Buffer.concat([...Object.entries(files).map(([n, b]) => tarEntry(n, Buffer.from(b))), Buffer.alloc(1024)]);
  const arMember = (name: string, body: Buffer): Buffer => {
    const h = Buffer.from(`${name.padEnd(16)}${"0".padEnd(12)}${"0".padEnd(6)}${"0".padEnd(6)}${"100644".padEnd(8)}${String(body.length).padEnd(10)}\`\n`, "latin1");
    return Buffer.concat([h, body, body.length % 2 === 1 ? Buffer.from("\n") : Buffer.alloc(0)]);
  };
  return Buffer.concat([Buffer.from("!<arch>\n"), arMember("debian-binary", Buffer.from("2.0\n")), arMember("control.tar", Buffer.alloc(1024)), arMember(dataName, tar)]);
}

describe("proxy VM image: kernel config check (D32)", () => {
  const good = "CONFIG_EXT4_FS=y\nCONFIG_SQUASHFS=y\nCONFIG_SQUASHFS_ZSTD=y\n";
  test("squashfs and its zstd decompressor built in pass", () => {
    expect(() => checkKernelConfig(good, "k")).not.toThrow();
  });
  test.each([
    ["no squashfs", "CONFIG_SQUASHFS_ZSTD=y\n", /lacks CONFIG_SQUASHFS=y/],
    ["no zstd for squashfs", "CONFIG_SQUASHFS=y\n# CONFIG_SQUASHFS_ZSTD is not set\n", /lacks CONFIG_SQUASHFS_ZSTD=y/],
    ["squashfs as a module (module loading is off before the mount)", "CONFIG_SQUASHFS=m\nCONFIG_SQUASHFS_ZSTD=y\n", /lacks CONFIG_SQUASHFS=y/],
    ["an empty config", "", /lacks CONFIG_SQUASHFS=y, CONFIG_SQUASHFS_ZSTD=y/],
  ])("%s is refused", (_label, config, message) => {
    expect(() => checkKernelConfig(config, "k")).toThrow(message);
  });

  test("the config is read from the pinned modules deb's data.tar", () => {
    const release = parseVmPartInputs(lock()).kernelRelease;
    const deb = fakeDeb({ "./boot/": "", [kernelConfigMember(release)]: good });
    expect(readDebDataMember(deb, kernelConfigMember(release), "deb")?.toString()).toBe(good);
    expect(readDebDataMember(deb, "./boot/config-other", "deb")).toBeUndefined();
    expect(() => readDebDataMember(fakeDeb({}, "data.tar.xz"), kernelConfigMember(release), "deb")).toThrow(/compressed/);
    expect(() => readDebDataMember(Buffer.from("not a deb"), kernelConfigMember(release), "deb")).toThrow(/not a deb/);
  });

  test("preflight: a pinned kernel without squashfs-zstd refuses before any build; reclaim: a kernel that has it passes", () => {
    const inputs = parseVmPartInputs(lock());
    const member = kernelConfigMember(inputs.kernelRelease);
    const files = (config: string | undefined) => ({
      vmDockerfile,
      proxyDockerfile,
      kernelModulesDeb: fakeDeb(config === undefined ? {} : { [member]: config }),
    });
    expect(() => preflightVmParts(inputs, files("CONFIG_SQUASHFS=y\n"))).toThrow(/lacks CONFIG_SQUASHFS_ZSTD=y.*Nothing was built/);
    expect(() => preflightVmParts(inputs, files(undefined))).toThrow(/has no \.\/boot\/config-.*Nothing was built/);
    expect(preflightVmParts(inputs, files(good))).toContain("AS proxy-build");
  });
});

describe("no network in a compile stage (review S6)", () => {
  test("the parts Dockerfile passes; only the crate fetch stage has network", () => {
    expect(() => assertOfflineDockerfile(vmDockerfile, "vm", VM_FETCH_STAGES)).not.toThrow();
  });

  test.each([
    ["the cargo compile", "RUN --network=none cargo build", "RUN cargo build"],
    ["the proxy image's mksquashfs step", "RUN --network=none --mount=type=bind,source=proxy", "RUN --mount=type=bind,source=proxy"],
    ["a frontend pulled by a syntax line", "ARG RUNFREE_VM_RUST_IMAGE\n", "# syntax=docker/dockerfile:1.7\nARG RUNFREE_VM_RUST_IMAGE\n"],
  ])("%s with network is refused", (_label, from, to) => {
    expect(vmDockerfile).toContain(from);
    expect(() => assertOfflineDockerfile(vmDockerfile.replace(from, to), "vm", VM_FETCH_STAGES)).toThrow(/network|syntax/);
  });

  test("the proxy binary compile with network is refused before any build", () => {
    const inputs = parseVmPartInputs(lock());
    const online = proxyDockerfile.replace("RUN --network=none set -eu", "RUN set -eu");
    expect(online).not.toBe(proxyDockerfile);
    const deb = fakeDeb({ [kernelConfigMember(inputs.kernelRelease)]: "CONFIG_SQUASHFS=y\nCONFIG_SQUASHFS_ZSTD=y\n" });
    expect(() => preflightVmParts(inputs, { vmDockerfile, proxyDockerfile: online, kernelModulesDeb: deb })).toThrow(/stage proxy-build runs with network/);
  });
});

describe("one proxy binary (D2, D25)", () => {
  const derived = proxyBinaryDockerfile(proxyDockerfile);
  const lines = (text: string) => text.replace(/\\\n/g, " ").split("\n").map((l) => l.trim()).filter((l) => l !== "" && !l.startsWith("#"));

  test("the proxy image's binary is compiled by the Docker proxy image's own build stage, every instruction in order", () => {
    const all = lines(proxyDockerfile);
    const start = all.indexOf("FROM ${RUNFREE_BUN_IMAGE} AS proxy-build");
    const end = all.findIndex((l, i) => i > start && l.startsWith("FROM "));
    const stage = all.slice(start + 1, end);
    expect(stage.some((l) => l.startsWith("RUN --network=none") && l.includes("bun build --compile"))).toBe(true);
    const got = lines(derived).filter((l) => !l.startsWith("FROM ") && !l.startsWith("ARG ") && !l.startsWith("COPY --from=proxy-build"));
    expect(got).toEqual(stage);
    expect(derived).not.toMatch(/^#\s*syntax=/m);
    expect(dockerfileStages(derived).map((s) => s.name)).toEqual([PROXY_FETCH_STAGE, "proxy-build", "proxy-binary"]);
    expect(derived).toMatch(/^FROM scratch AS proxy-binary\nCOPY --from=proxy-build \/out\/runfree-proxy \/runfree-proxy$/m);
  });

  test("the proxy binary builds with the lock's Bun image (the Docker proxy image's) on the pinned builder", () => {
    const inputs = parseVmPartInputs(lock());
    expect(inputs.bunImage).toBe((lock() as any).images.bun.ref);
    expect(proxyBinaryBuildArgv(inputs, "/ctx", "/out", false)).toEqual([
      "buildx", "build", "--builder", builderCreateArgv(inputs)[3], "--platform", "linux/amd64",
      "--build-arg", `RUNFREE_BUN_IMAGE=${inputs.bunImage}`, "--target", "proxy-binary", "--output", "type=local,dest=/out", "/ctx",
    ]);
  });

  test("a proxy Dockerfile without the build stage is refused", () => {
    expect(() => proxyBinaryDockerfile(proxyDockerfile.replace("AS proxy-build", "AS build"))).toThrow(/no `FROM \$\{RUNFREE_BUN_IMAGE\} AS proxy-build`/);
  });
});

describe("proxy VM image contents and boot path (VM-PX-1, VM-PX-3, VM-PX-11)", () => {
  const proxyRun = lines(vmDockerfile).find((i) => i.includes("/parts/proxy.squashfs")) as string;
  function lines(text: string): string[] {
    return text.replace(/\\\n/g, " ").split("\n").map((l) => l.trim()).filter((l) => l !== "" && !l.startsWith("#"));
  }

  test("a reproducible read-only squashfs-zstd image", () => {
    expect(proxyRun).toMatch(/^RUN --network=none /);
    expect(proxyRun).toMatch(/touch -h -d @0/);
    expect(proxyRun).toMatch(/mksquashfs "\$T" \/parts\/proxy\.squashfs -noappend -reproducible -mkfs-time 0 -all-time 0 -all-root\s+-no-xattrs -comp zstd /);
  });

  test("it holds what vm-entry runs at the paths it runs them from, and no firewall tools", () => {
    expect(proxyRun).toContain('install -m 0755 /proxy-bin/runfree-proxy "$T/app/proxy/runfree-proxy"');
    expect(proxyRun).toContain('install -m 0755 /x/utilLinux/usr/bin/setpriv "$T/usr/bin/setpriv"');
    expect(proxyRun).toContain(`install -m 0755 /rust/vsockbridge "$T${PROXY_VM_PATHS.bridge}"`);
    expect(proxyRun).toMatch(/for applet in [^;]*\bmount\b[^;]*; do ln -s busybox/);
    expect(proxyRun).not.toMatch(/\bnft\b|nftables|iproute2|ca-certificates/);
    // Every binary's libraries resolve inside the image, or the build fails.
    expect(proxyRun).toMatch(/for bin in app\/proxy\/runfree-proxy usr\/bin\/setpriv; do .*--list/);
  });

  test("D35: every shipped Ubuntu package has its copyright file in licenses/ (libgcc-s1 has none of its own)", () => {
    const loop = lines(vmDockerfile).find((i) => i.includes("licenses/${name}.copyright")) as string;
    const inputs = parseVmPartInputs(lock());
    for (const role of VM_SHIPPED_PACKAGE_ROLES) {
      if (role === "libgccS1") continue;
      const name = role === "kernelImage" ? "linux-image" : inputs.debs[role].package;
      expect(loop).toContain(`${role}:${name}`);
    }
  });

  test("the shared initramfs boots the proxy image only after the lock line, read-only, and execs vm-entry as PID 1", () => {
    const init = fs.readFileSync(path.join(repoRoot, "packages/vm-runtime/initramfs/agent/init"), "utf8");
    const locked = init.indexOf('echo "[init] LOCKED"');
    const proxy = init.indexOf("rf.role=proxy ]");
    expect(locked).toBeGreaterThan(0);
    expect(proxy).toBeGreaterThan(locked);
    const branch = init.slice(proxy, init.indexOf("\nfi\n", proxy));
    expect(branch).toMatch(/mount -t squashfs -o ro,nodev \/dev\/vda \/newroot/);
    expect(branch).toMatch(/mount -t tmpfs -o mode=0755,nosuid,nodev run \/newroot\/run/);
    expect(branch).toMatch(/exec \$B switch_root \/newroot \/app\/proxy\/runfree-proxy vm-entry$/m);
    expect(branch).not.toMatch(/ext4|rw /);
  });
});

describe("darwin-arm64 guest parts (plan phase M, M0; spec §18, D22)", () => {
  test("the committed lock parses: arm64 debs from the Ubuntu ports pool, rust-std of the pinned Rust release", () => {
    const inputs = parseDarwinArm64Inputs(lock());
    expect(inputs.kernelRelease).toMatch(/^\d+\.\d+\.\d+-\d+-generic$/);
    for (const deb of Object.values(inputs.debs)) {
      expect(deb.url).toMatch(/^https:\/\/snapshot\.ubuntu\.com\/ubuntu\/\d{8}T\d{6}Z\/pool\//);
      expect(deb.filename).toMatch(/_arm64\.deb$/);
    }
    expect(inputs.rustStd.url).toContain(`rust-std-${/^rust:(\d+\.\d+\.\d+)/.exec(lock().vm.images.rust.ref)?.[1]}-aarch64-unknown-linux-musl.tar.gz`);
    // The linux-x64 inputs do not see the section, and are unchanged by it.
    const { darwinArm64: _d, ...vmOnly } = lock().vm;
    expect(parseVmPartInputs({ ...lock(), vm: vmOnly })).toEqual(parseVmPartInputs(lock()));
  });

  const refusals: Array<[string, (l: ReturnType<typeof lock>) => void, RegExp]> = [
    ["no darwinArm64 section", (l) => delete l.vm.darwinArm64, /missing vm.darwinArm64/],
    ["the live ports archive", (l) => (l.vm.darwinArm64.ubuntuArchive.url = "https://ports.ubuntu.com/ubuntu-ports"), /darwinArm64.ubuntuArchive.url must be https:\/\/snapshot/],
    ["an amd64 deb in an arm64 role", (l) => (l.vm.darwinArm64.debs.busybox.filename = l.vm.darwinArm64.debs.busybox.filename.replace("_arm64", "_amd64")), /arm64 pool file of busybox-static/],
    ["another busybox package", (l) => (l.vm.darwinArm64.debs.busybox.package = "busybox"), /must be busybox-static/],
    ["kernel modules of another version", (l) => (l.vm.darwinArm64.debs.kernelModules.version = "6.8.0-151.152"), /arm64 pool file|must equal/],
    ["an extra role", (l) => (l.vm.darwinArm64.debs.virtiofsd = l.vm.debs.virtiofsd), /unexpected vm.darwinArm64.debs.virtiofsd/],
    ["another libc package", (l) => (l.vm.darwinArm64.debs.libc6.package = "libc6-dev"), /must be libc6/],
    ["no arm64 util-linux (setpriv)", (l) => delete l.vm.darwinArm64.debs.utilLinux, /missing vm.darwinArm64.debs.utilLinux/],
    ["no Bun runtime", (l) => delete l.vm.darwinArm64.bun, /missing vm.darwinArm64.bun/],
    ["a Bun runtime of another release than images.bun", (l) => (l.vm.darwinArm64.bun.url = l.vm.darwinArm64.bun.url.replace(/bun-v[\d.]+\//, "bun-v1.3.0/")), /Bun 1.3.0, but images.bun is Bun/],
    ["a Bun runtime from another host", (l) => (l.vm.darwinArm64.bun.url = l.vm.darwinArm64.bun.url.replace("github.com/oven-sh", "github.com/evil")), /official github.com\/oven-sh\/bun release/],
    ["a Bun runtime for another platform", (l) => (l.vm.darwinArm64.bun.url = l.vm.darwinArm64.bun.url.replace("linux-aarch64", "linux-x64")), /bun-linux-aarch64.zip url/],
    ["a Bun runtime over http", (l) => (l.vm.darwinArm64.bun.url = l.vm.darwinArm64.bun.url.replace("https:", "http:")), /bun-linux-aarch64.zip url/],
    ["a Bun runtime target other than linux-aarch64", (l) => (l.vm.darwinArm64.bun.target = "linux-x64"), /bun.target must be linux-aarch64/],
    ["a Bun runtime without a hash", (l) => delete l.vm.darwinArm64.bun.sha256, /missing vm.darwinArm64.bun.sha256/],
    ["a rust-std of another Rust release", (l) => (l.vm.darwinArm64.rustStd.url = l.vm.darwinArm64.rustStd.url.replace(/rust-std-[\d.]+-/, "rust-std-1.99.0-")), /Rust 1.99.0, but vm.images.rust is Rust/],
    ["a rust-std of another target", (l) => (l.vm.darwinArm64.rustStd.url = l.vm.darwinArm64.rustStd.url.replace("aarch64-unknown-linux-musl", "aarch64-unknown-linux-gnu")), /not aarch64-unknown-linux-musl/],
    ["a rust-std from another host", (l) => (l.vm.darwinArm64.rustStd.url = l.vm.darwinArm64.rustStd.url.replace("static.rust-lang.org", "evil.example")), /static.rust-lang.org rust-std/],
    ["a rust-std without a hash", (l) => delete l.vm.darwinArm64.rustStd.sha256, /missing vm.darwinArm64.rustStd.sha256/],
  ];
  test.each(refusals)("%s is refused", (_label, change, message) => {
    const l = lock();
    change(l);
    expect(() => parseDarwinArm64Inputs(l)).toThrow(message);
  });

  test("the Docker build: the pinned builder and images, the arm64 kernel release, the parts-darwin-arm64 target", () => {
    const inputs = parseDarwinArm64Inputs(lock());
    expect(darwinArm64DockerBuildArgv(inputs, "/ctx", "/out", false)).toEqual([
      "buildx", "build", "--builder", builderCreateArgv(inputs.base)[3], "--platform", "linux/amd64",
      "--build-arg", `RUNFREE_VM_RUST_IMAGE=${lock().vm.images.rust.ref}`,
      "--build-arg", `RUNFREE_VM_UBUNTU_IMAGE=${lock().vm.images.ubuntu.ref}`,
      "--build-arg", `RUNFREE_VM_KERNEL_RELEASE=${inputs.kernelRelease}`,
      "--target", "parts-darwin-arm64", "--output", "type=local,dest=/out", "/ctx",
    ]);
  });

  const all = DARWIN_ARM64_KERNEL_OPTIONS.map((o) => `${o}=y`).join("\n");
  test.each([
    ["no virtio console (the framework's ports and hvc0)", all.replace("CONFIG_VIRTIO_CONSOLE=y", "CONFIG_VIRTIO_CONSOLE=m"), /lacks CONFIG_VIRTIO_CONSOLE=y/],
    ["no virtio PCI (every framework device)", all.replace("CONFIG_VIRTIO_PCI=y\n", ""), /lacks CONFIG_VIRTIO_PCI=y/],
    ["no lockdown LSM (the lock step)", all.replace("CONFIG_SECURITY_LOCKDOWN_LSM=y", "# CONFIG_SECURITY_LOCKDOWN_LSM is not set"), /lacks CONFIG_SECURITY_LOCKDOWN_LSM=y/],
  ])("an arm64 kernel config with %s is refused", (_label, config, message) => {
    expect(() => checkDarwinArm64KernelConfig(config, "k")).toThrow(message);
  });

  test("preflight: a bad arm64 kernel config or a networked arm64 compile refuses before any build; reclaim: the good one passes", () => {
    const inputs = parseDarwinArm64Inputs(lock());
    const deb = (config: string) => fakeDeb({ [kernelConfigMember(inputs.kernelRelease)]: config });
    const files = (o: Partial<{ vmDockerfile: string; proxyDockerfile: string; config: string }>) => ({
      vmDockerfile: o.vmDockerfile ?? vmDockerfile,
      proxyDockerfile: o.proxyDockerfile ?? proxyDockerfile,
      kernelModulesDeb: deb(o.config ?? all),
    });
    expect(() => preflightDarwinArm64Parts(inputs, files({ config: "CONFIG_VIRTIO_PCI=y\n" }))).toThrow(/arm64.*lacks .*Nothing was built/);
    const online = vmDockerfile.replace(/RUN --network=none set -eu \\\n && T=aarch64-unknown-linux-musl/, "RUN set -eu \\\n && T=aarch64-unknown-linux-musl");
    expect(online).not.toBe(vmDockerfile);
    expect(() => preflightDarwinArm64Parts(inputs, files({ vmDockerfile: online }))).toThrow(/stage rust-arm64 runs with network/);
    const onlineCheck = vmDockerfile.replace(/(AS proxy-check-darwin-arm64\n[^\n]*\n)RUN --network=none /, "$1RUN ");
    expect(onlineCheck).not.toBe(vmDockerfile);
    expect(() => preflightDarwinArm64Parts(inputs, files({ vmDockerfile: onlineCheck }))).toThrow(/stage proxy-check-darwin-arm64 runs with network/);
    // The arm64 proxy compile starts from the Docker image's build stage: a networked compile there is refused for arm64 too.
    const onlineProxy = proxyDockerfile.replace("RUN --network=none set -eu", "RUN set -eu");
    expect(() => preflightDarwinArm64Parts(inputs, files({ proxyDockerfile: onlineProxy }))).toThrow(/arm64 proxy binary Dockerfile.*stage proxy-build runs with network/);
    expect(preflightDarwinArm64Parts(inputs, files({}))).toContain(`AS ${PROXY_BINARY_ARM64_TARGET}`);
  });

  test("the Bun linux-aarch64 zip is hashed against the lock before it is written", async () => {
    const bun = { ...parseDarwinArm64Inputs(lock()).bun, sha256: sha("good zip") };
    const cache = tmp();
    const serve = (body: string): Fetcher => async () => ({ ok: true, status: 200, arrayBuffer: async () => new TextEncoder().encode(body).buffer as ArrayBuffer });
    await expect(fetchCheckedBunRuntime(bun, cache, serve("evil zip"))).rejects.toThrow(/sha256 mismatch for Bun .* linux-aarch64.*nothing was written/);
    expect(fs.readdirSync(cache)).toEqual([]);
    expect(fs.readFileSync(await fetchCheckedBunRuntime(bun, cache, serve("good zip")), "utf8")).toBe("good zip");
  });

  test("the rust-std tarball is hashed against the lock before it is written", async () => {
    const std = { ...parseDarwinArm64Inputs(lock()).rustStd, sha256: sha("good std") };
    const cache = tmp();
    const serve = (body: string): Fetcher => async () => ({ ok: true, status: 200, arrayBuffer: async () => new TextEncoder().encode(body).buffer as ArrayBuffer });
    await expect(fetchCheckedRustStd(std, cache, serve("evil std"))).rejects.toThrow(/sha256 mismatch for rust-std .* aarch64-unknown-linux-musl.*nothing was written/);
    expect(fs.readdirSync(cache)).toEqual([]);
    expect(fs.readFileSync(await fetchCheckedRustStd(std, cache, serve("good std")), "utf8")).toBe("good std");
  });

  const stageLines = (name: string): string[] => {
    const stages = dockerfileStages(vmDockerfile);
    const stage = stages.find((st) => st.name === name);
    if (stage === undefined) throw new Error(`no stage ${name}`);
    return stage.runs;
  };

  test("the arm64 agent initramfs is the linux-x64 recipe byte for byte; the converter's cpio step is the same reproducible rule", () => {
    const linux = stageLines("assemble");
    const darwin = stageLines("assemble-darwin-arm64");
    const out = (lines: readonly string[], file: string) => lines.find((r) => r.includes(`> ${file}`)) as string;
    expect(out(linux, "/parts/agent-initrd.cpio.gz")).toBeDefined();
    expect(out(darwin, "/parts/agent-initrd.cpio.gz")).toBe(out(linux, "/parts/agent-initrd.cpio.gz"));
    // The converter: from the touch to the gzip, the same rule (the darwin tree is built and checked in its own stages).
    const cpio = (run: string) => run.slice(run.indexOf('find "$T" -exec touch -h -d @0 {} +'));
    expect(cpio(out(darwin, "/parts/converter-initrd.cpio.gz"))).toBe(cpio(out(linux, "/parts/converter-initrd.cpio.gz")));
    expect(cpio(out(linux, "/parts/converter-initrd.cpio.gz"))).toMatch(/cpio -o -H newc --reproducible --owner=0:0 --quiet.*gzip -9 -n > \/parts\/converter-initrd\.cpio\.gz/);
  });

  test("the darwin-arm64 converter tree: the linux-x64 files plus Ubuntu's mke2fs, its mke2fs.conf and the glibc libraries it links; offline; linux-x64 ships no mke2fs", () => {
    const tree = runOf("converter-tree-darwin-arm64", "/conv-tree");
    expect(tree).toMatch(/^RUN --network=none /);
    for (const step of [
      'install -m 0755 /x/busybox/usr/bin/busybox "$T/bin/busybox"',
      'install -m 0755 /rust/vsockbridge "$T/rf/vsockbridge"',
      'install -m 0755 /initramfs/converter/init "$T/init"',
    ]) {
      expect(stageLines("assemble").join("\n")).toContain(step);
      expect(tree).toContain(step);
    }
    expect(tree).toContain('install -m 0755 "${mke2fs}" "$T/sbin/mke2fs"');
    expect(tree).toContain('install -m 0644 /x/e2fsprogs/etc/mke2fs.conf "$T/etc/mke2fs.conf"');
    for (const so of ["libext2fs.so.2", "libe2p.so.2", "libcom_err.so.2", "libblkid.so.1", "libuuid.so.1"]) expect(tree).toContain(`:${so}`);
    expect(tree).toContain('ln -s aarch64-linux-gnu/ld-linux-aarch64.so.1 "$T/usr/lib/ld-linux-aarch64.so.1"');
    expect(tree).not.toMatch(/x86_64|\/debs\//);
    // The tree the cpio step packs is the one the check stage passed.
    const assemble = vmDockerfile.slice(vmDockerfile.indexOf("AS assemble-darwin-arm64\n"), vmDockerfile.indexOf("FROM scratch AS parts-darwin-arm64\n"));
    expect(assemble).toContain("COPY --from=converter-check-darwin-arm64 /conv-tree/ /conv-tree/");
    expect(assemble).not.toMatch(/COPY --from=converter-tree-darwin-arm64/);
    const x64 = joined(vmDockerfile.slice(0, vmDockerfile.indexOf("FROM scratch AS parts\n")));
    expect(x64.filter((l) => /mke2fs|e2fsprogs/.test(l))).toEqual([]);
  });

  test("the converter init formats its disk only with rf.format=1, after the lock and before the mount, with the Linux host's mkfs.ext4 options", () => {
    const init = fs.readFileSync(path.join(repoRoot, "packages/vm-runtime/initramfs/converter/init"), "utf8");
    const at = (needle: string) => {
      const i = init.indexOf(needle);
      expect(i, needle).toBeGreaterThan(-1);
      return i;
    };
    const locked = at('echo "[init] LOCKED"');
    const format = at('*" rf.format=1 "*) /sbin/mke2fs -q -F -t ext4 -E root_owner=0:0 /dev/vda || bootfail "format output disk" ;;');
    const mount = at("$B mount -t ext4 -o rw,nosuid,nodev,noexec /dev/vda /out");
    expect(locked).toBeLessThan(format);
    expect(format).toBeLessThan(mount);
    // The only mke2fs call, and the host's own options (image-convert.ts defaultMkfs).
    expect(init.match(/mke2fs/g)).toHaveLength(2);
    const host = fs.readFileSync(path.join(repoRoot, "packages/cli/src/vm/image-convert.ts"), "utf8");
    expect(host).toContain('spawnSync("mkfs.ext4", ["-q", "-F", "-E", "root_owner=0:0", file]');
  });

  test("the converter check stage refuses a non-AArch64 binary, a missing loader or a missing library before the cpio", () => {
    const check = runOf("converter-check-darwin-arm64", "readelf");
    expect(check).toMatch(/^RUN --network=none /);
    expect(check).toMatch(/for f in sbin\/mke2fs bin\/busybox rf\/vsockbridge \$\(cd "\$T" && ls "\$L"\/\*\.so\*\)/);
    expect(check).toContain("readelf -hW \"$T/$f\" | grep -q 'Machine: *AArch64' || { echo \"$f is not an AArch64 ELF\" >&2; exit 1; }");
    expect(check).toContain("needs the loader $interp, which the tree lacks");
    expect(check).toContain('[ -e "$T/$L/$lib" ] || { echo "$f needs $lib, which the tree lacks" >&2; exit 1; }');
    expect(check).toMatch(/&& \[ -n "\$\(readelf -lW "\$T\/sbin\/mke2fs"/);
  });

  test("the kernel is Ubuntu's arm64 vmlinuz gunzipped and checked for the arm64 Image magic; no rfconfine or virtiofsd", () => {
    const run = stageLines("assemble-darwin-arm64").find((r) => r.includes('"$P/Image"')) as string;
    expect(run).toMatch(/gzip -dc "\/x\/kernelImage\/boot\/vmlinuz-\$\{RUNFREE_VM_KERNEL_RELEASE\}" > "\$P\/Image"/);
    expect(run).toContain('test "$(dd if="$P/Image" bs=1 skip=56 count=4 2>/dev/null)" = "ARMd"');
    const darwin = ["proxy-tree-darwin-arm64", "proxy-check-darwin-arm64", "assemble-darwin-arm64"].flatMap(stageLines).join("\n");
    expect(darwin).not.toMatch(/rfconfine|virtiofsd/);
    expect(stageLines("rust-arm64").join("\n")).toMatch(/cargo build --release --locked --offline --target "\$\{T\}" -p vsockbridge/);
  });

  test("the linux-x64 parts stage reads no darwin-arm64 stage", () => {
    expect(vmDockerfile).toMatch(/FROM scratch AS parts\nCOPY --from=assemble \/parts\/ \/\n/);
    const assemble = vmDockerfile.slice(vmDockerfile.indexOf("AS assemble\n"), vmDockerfile.indexOf("FROM scratch AS parts\n"));
    expect(assemble).not.toMatch(/arm64|aarch64/);
  });

  const joined = (text: string) => text.replace(/\\\n/g, " ").split("\n").map((l) => l.trim()).filter((l) => l !== "" && !l.startsWith("#"));
  const runOf = (stage: string, needle: string) => joined(vmDockerfile.slice(vmDockerfile.indexOf(`AS ${stage}\n`))).find((l) => l.includes(needle)) as string;

  test("the blank OAuth disk (macOS has no mkfs.ext4): 16 MiB, root owned like the host's mkfs, reproducible, offline, darwin only", () => {
    const run = runOf("assemble-darwin-arm64", "/parts/oauth-blank.ext4");
    expect(run).toMatch(/^RUN --network=none /);
    expect(run).toContain('truncate -s 16M "$D"');
    // Reproducible: fixed UUID, directory hash seed and time.
    expect(run).toMatch(/E2FSPROGS_FAKE_TIME=1 mkfs\.ext4 -q -F -U [0-9a-f-]{36}\s+-E root_owner=0:0,hash_seed=[0-9a-f-]{36} "\$D"/);
    expect(run).toContain('test "$(stat -c %s "$D")" = 16777216');
    // The Linux host's own mkfs.ext4 makes the same size with the same owner.
    expect(16 * 1024 * 1024).toBe(OAUTH_DISK_BYTES);
    const x64 = vmDockerfile.slice(0, vmDockerfile.indexOf("FROM scratch AS parts\n"));
    expect(joined(x64).filter((l) => l.includes("oauth-blank.ext4"))).toEqual([]);
  });

  test("the arm64 proxy image: the linux-x64 squash step byte for byte, from the tree the check stage passed", () => {
    const x64 = joined(vmDockerfile).find((l) => l.includes("/parts/proxy.squashfs")) as string;
    const arm = runOf("assemble-darwin-arm64", "/parts/proxy.squashfs");
    const squash = (run: string) => /mksquashfs "\$T" \/parts\/proxy\.squashfs [^&]*/.exec(run)?.[0];
    expect(squash(arm)).toBeDefined();
    expect(squash(arm)).toBe(squash(x64));
    expect(arm).toMatch(/touch -h -d @0/);
    const assemble = vmDockerfile.slice(vmDockerfile.indexOf("AS assemble-darwin-arm64\n"), vmDockerfile.indexOf("FROM scratch AS parts-darwin-arm64\n"));
    expect(assemble).toContain("COPY --from=proxy-check-darwin-arm64 /proxy-tree/ /proxy-tree/");
    expect(assemble).not.toMatch(/COPY --from=proxy-tree-darwin-arm64/);
  });

  test("the arm64 proxy tree holds what vm-entry runs at the linux-x64 paths, arm64 builds, and no firewall tools", () => {
    const tree = runOf("proxy-tree-darwin-arm64", "/proxy-tree");
    const x64 = joined(vmDockerfile).find((l) => l.includes("/parts/proxy.squashfs")) as string;
    for (const step of [
      'install -m 0755 /proxy-bin/runfree-proxy "$T/app/proxy/runfree-proxy"',
      'install -m 0755 /x/utilLinux/usr/bin/setpriv "$T/usr/bin/setpriv"',
      'install -m 0755 /x/busybox/usr/bin/busybox "$T/usr/bin/busybox"',
      `install -m 0755 /rust/vsockbridge "$T${PROXY_VM_PATHS.bridge}"`,
      'for applet in sh mount umount ip cat ls; do ln -s busybox "$T/usr/bin/${applet}"; done',
      'mkdir -p "$T/app/proxy" "$T/usr/bin" "$T/usr/local/bin"',
    ]) {
      expect(x64).toContain(step.replace(' "$T/usr/local/bin"', ' "$T/usr/local/bin"'));
      expect(tree).toContain(step);
    }
    expect(tree).toMatch(/^RUN --network=none --mount=type=bind,source=proxy-arm64,target=\/proxy-bin /);
    expect(tree).toContain("L=usr/lib/aarch64-linux-gnu");
    expect(tree).toContain('ln -s aarch64-linux-gnu/ld-linux-aarch64.so.1 "$T/usr/lib/ld-linux-aarch64.so.1"');
    expect(tree).toContain("dpkg-deb -x \"/debs-arm64/${deb}.deb\"");
    expect(tree).not.toMatch(/x86_64|\/debs\/|\bnft\b|nftables|iproute2|ca-certificates/);
  });

  test("the check stage refuses a non-AArch64 binary, a missing loader or a missing library before the squash", () => {
    const check = runOf("proxy-check-darwin-arm64", "readelf");
    expect(check).toMatch(/^RUN --network=none /);
    expect(check).toMatch(/for f in app\/proxy\/runfree-proxy usr\/bin\/setpriv usr\/bin\/busybox usr\/local\/bin\/vsockbridge \$\(cd "\$T" && ls "\$L"\/\*\.so\*\)/);
    expect(check).toContain("readelf -hW \"$T/$f\" | grep -q 'Machine: *AArch64' || { echo \"$f is not an AArch64 ELF\" >&2; exit 1; }");
    expect(check).toContain('needs the loader $interp, which the image lacks');
    expect(check).toContain('[ -e "$T/$L/$lib" ] || { echo "$f needs $lib, which the image lacks" >&2; exit 1; }');
    // The proxy is glibc-linked: a binary with no interpreter means the wrong file.
    expect(check).toMatch(/&& \[ -n "\$\(readelf -lW "\$T\/app\/proxy\/runfree-proxy"/);
  });

  test("D35: every shipped arm64 package has its copyright file in licenses/", () => {
    const loop = runOf("assemble-darwin-arm64", "licenses/${name}.copyright");
    const inputs = parseDarwinArm64Inputs(lock());
    for (const role of DARWIN_ARM64_SHIPPED_PACKAGE_ROLES) {
      expect(loop).toContain(`${role}:${role === "kernelImage" ? "linux-image" : inputs.debs[role].package}`);
    }
  });

  test("a darwin-arm64 parts folder records under its own target; the Linux build's folder lacks only the Mac helpers", () => {
    const dir = tmp();
    for (const [n, c] of Object.entries({ Image: "k", "agent-initrd.cpio.gz": "a", "converter-initrd.cpio.gz": "c", "proxy.squashfs": "p", "oauth-blank.ext4": "o" })) fs.writeFileSync(path.join(dir, n), c);
    const guest = { withoutHostBuilt: true } as const;
    const m = recordVmPartsFolder(dir, "0.7.0", "darwin-arm64", guest);
    expect(m.target).toBe("darwin-arm64");
    fs.writeFileSync(path.join(dir, "SHA256SUMS"), renderSha256Sums(m));
    expect(checkVmPartsFolder(dir, "0.7.0", "darwin-arm64", guest).parts).toEqual(m.parts);
    // Not yet a complete darwin-arm64 folder, and not a linux-x64 one.
    expect(() => checkVmPartsFolder(dir, "0.7.0", "darwin-arm64")).toThrow(/missing required part rf-vz/);
    expect(() => checkVmPartsFolder(dir, "0.7.0")).toThrow(/missing required part rfconfine/);
    // With the helpers it is complete.
    fs.writeFileSync(path.join(dir, "rf-vz"), "vz");
    fs.writeFileSync(path.join(dir, "SHA256SUMS"), renderSha256Sums(recordVmPartsFolder(dir, "0.7.0", "darwin-arm64")));
    expect(Object.keys(checkVmPartsFolder(dir, "0.7.0", "darwin-arm64").parts)).toEqual(expect.arrayContaining(["rf-vz"]));
    fs.rmSync(path.join(dir, "proxy.squashfs"));
    fs.rmSync(path.join(dir, "SHA256SUMS"));
    expect(() => recordVmPartsFolder(dir, "0.7.0", "darwin-arm64", guest)).toThrow(/missing required part proxy.squashfs/);
  });

  test("a proxy build label file is exactly sha256:<64 hex> and a newline", () => {
    const label = `sha256:${"a".repeat(64)}`;
    expect(PROXY_BUILD_FILE).toBe("proxy-build");
    expect(parseProxyBuildLabel(`${label}\n`, "proxy-build")).toBe(label);
    for (const bad of [label, `${label}\n\n`, `sha256:${"A".repeat(64)}\n`, `sha256:${"a".repeat(63)}\n`, `sha512:${"a".repeat(64)}\n`, ` ${label}\n`]) {
      expect(() => parseProxyBuildLabel(bad, "proxy-build")).toThrow(/not a proxy build label/);
    }
  });
});

describe("the arm64 proxy binary (D2, D25; plan phase M, M1)", () => {
  const arm = proxyBinaryDockerfileLinuxArm64(proxyDockerfile);
  const compileFlags = (text: string, out: string) =>
    text.replace(/\\\n/g, " ").split("\n").flatMap((l) => [...l.matchAll(new RegExp(`bun build --compile ([^&]*?) main\\.js --outfile ${out.replace(/\//g, "\\/")}\\/runfree-proxy`, "g"))].map((m) => m[1]));

  test("compiles from the Docker image's own build stage with its compile flags, plus only the arm64 target and the pinned runtime", () => {
    expect(arm.startsWith(proxyBinaryDockerfile(proxyDockerfile).trimEnd())).toBe(true);
    expect(dockerfileStages(arm).map((s) => s.name)).toEqual([PROXY_FETCH_STAGE, "proxy-build", "proxy-binary", "proxy-build-linux-arm64", PROXY_BINARY_ARM64_TARGET]);
    expect(arm).toMatch(/^FROM proxy-build AS proxy-build-linux-arm64\nCOPY bun-linux-aarch64\/bun \/bun-linux-aarch64\/bun\n/m);
    const [x64] = compileFlags(proxyDockerfile, "/out");
    expect(x64).toBeDefined();
    const want = `--target=bun-linux-arm64 --compile-executable-path /bun-linux-aarch64/bun ${x64}`;
    expect(compileFlags(arm, "/out-arm64")).toEqual([want]);
    expect(compileFlags(arm, "/check-arm64")).toEqual([want]);
    expect(arm).toContain("cmp /out-arm64/runfree-proxy /check-arm64/runfree-proxy");
    expect(arm).toContain(`test "$(od -An -tx1 -j18 -N2 /out-arm64/runfree-proxy | tr -d ' \\n')" = "b700"`);
    expect(arm).toMatch(/^FROM scratch AS proxy-binary-linux-arm64\nCOPY --from=proxy-build-linux-arm64 \/out-arm64\/runfree-proxy \/runfree-proxy$/m);
    expect(() => assertOfflineDockerfile(arm, "arm64 proxy", [PROXY_FETCH_STAGE])).not.toThrow();
  });

  test("builds on the amd64 builder (a cross-compile, no emulation) with the lock's Bun image", () => {
    const inputs = parseVmPartInputs(lock());
    expect(proxyBinaryBuildArgv(inputs, "/ctx", "/out", true, PROXY_BINARY_ARM64_TARGET)).toEqual([
      "buildx", "build", "--builder", builderCreateArgv(inputs)[3], "--platform", "linux/amd64", "--no-cache",
      "--build-arg", `RUNFREE_BUN_IMAGE=${inputs.bunImage}`, "--target", PROXY_BINARY_ARM64_TARGET, "--output", "type=local,dest=/out", "/ctx",
    ]);
  });

  test.each([
    ["no compile step to repeat", proxyDockerfile.replace(/ main\.js --outfile \/out\/runfree-proxy/, " main.ts --outfile /out/runfree-proxy"), /no `bun build --compile … main.js --outfile \/out\/runfree-proxy`/],
    ["a compile that already picks a target", proxyDockerfile.replace("bun build --compile --external source-map main.js --outfile /out/runfree-proxy", "bun build --compile --target=bun-linux-x64 --external source-map main.js --outfile /out/runfree-proxy"), /cannot add its target/],
  ])("a proxy Dockerfile with %s is refused", (_label, text, message) => {
    expect(text).not.toBe(proxyDockerfile);
    expect(() => proxyBinaryDockerfileLinuxArm64(text)).toThrow(message);
  });
});

describe("readZipMember (the Bun release zip)", () => {
  type Entry = { name: string; data: Buffer; method?: 0 | 8; mode?: number; crc?: number; size?: number };
  /** A minimal zip writer: local headers, central directory, end record. */
  function zip(entries: readonly Entry[]): Buffer {
    const locals: Buffer[] = [];
    const centrals: Buffer[] = [];
    let offset = 0;
    for (const e of entries) {
      const method = e.method ?? 8;
      const body = method === 8 ? deflateRawSync(e.data) : e.data;
      const name = Buffer.from(e.name);
      const crc = e.crc ?? crc32(e.data);
      const size = e.size ?? e.data.length;
      const local = Buffer.alloc(30);
      local.writeUInt32LE(0x04034b50, 0);
      local.writeUInt16LE(method, 8);
      local.writeUInt32LE(crc, 14);
      local.writeUInt32LE(body.length, 18);
      local.writeUInt32LE(size, 22);
      local.writeUInt16LE(name.length, 26);
      const central = Buffer.alloc(46);
      central.writeUInt32LE(0x02014b50, 0);
      central.writeUInt16LE(method, 10);
      central.writeUInt32LE(crc, 16);
      central.writeUInt32LE(body.length, 20);
      central.writeUInt32LE(size, 24);
      central.writeUInt16LE(name.length, 28);
      central.writeUInt32LE(((e.mode ?? 0o100755) << 16) >>> 0, 38);
      central.writeUInt32LE(offset, 42);
      locals.push(local, name, body);
      centrals.push(central, name);
      offset += 30 + name.length + body.length;
    }
    const cd = Buffer.concat(centrals);
    const end = Buffer.alloc(22);
    end.writeUInt32LE(0x06054b50, 0);
    end.writeUInt16LE(entries.length, 8);
    end.writeUInt16LE(entries.length, 10);
    end.writeUInt32LE(cd.length, 12);
    end.writeUInt32LE(offset, 16);
    return Buffer.concat([...locals, cd, end]);
  }
  const bun = Buffer.from("\x7fELF arm64 bun ".repeat(1000));
  const member = "bun-linux-aarch64/bun";

  test.each([["deflated", 8], ["stored", 0]] as const)("reads the one %s member, byte for byte", (_label, method) => {
    const z = zip([{ name: "bun-linux-aarch64/", data: Buffer.alloc(0), method: 0, mode: 0o40755 }, { name: member, data: bun, method }]);
    expect(readZipMember(z, member, "zip").equals(bun)).toBe(true);
  });

  test.each<[string, Buffer, RegExp]>([
    ["not a zip", Buffer.from("plain text, no end record".padEnd(64, ".")), /not a zip/],
    ["no such member", zip([{ name: "bun-linux-x64/bun", data: bun }]), /has no bun-linux-aarch64\/bun/],
    ["the member twice", zip([{ name: member, data: bun }, { name: member, data: Buffer.from("other") }]), /appears twice/],
    ["a CRC-32 that does not match", zip([{ name: member, data: bun, crc: 1 }]), /CRC-32 does not match/],
    ["a size that does not match", zip([{ name: member, data: bun, size: 5 }]), /bytes, the directory says 5/],
    ["a link, not a file", zip([{ name: member, data: Buffer.from("/etc/passwd"), method: 0, mode: 0o120777 }]), /is not a regular file/],
  ])("refuses %s", (_label, z, message) => {
    expect(() => readZipMember(z, member, "zip")).toThrow(message);
  });
});
