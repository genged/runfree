import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { afterEach, beforeEach, describe, expect, test } from "vitest";

import { createHash } from "node:crypto";

import { ARM64_PORTS_ARCHIVE, inReleaseUrl, packagesIndexUrls, rustChannelUrl, UBUNTU_ARCHIVE_KEY } from "./vm-input-refresh.ts";
import { VM_UBUNTU_PORTS_ARCHIVE, VM_UBUNTU_SUITES } from "./vm-parts.ts";

const repoRoot = path.resolve(new URL("..", import.meta.url).pathname);
const runtimeRoot = path.join(repoRoot, "dist", "runtime");
const lockPath = path.join(repoRoot, "packages", "agent-runtime", "runtime-inputs.lock.json");
const embeddedAssetsPath = path.join(repoRoot, "packages", "cli", "src", "embedded-assets.generated.ts");

let tmp: string;
let originalLock: string;
let originalEmbeddedAssets: string;

function runUpdateRuntimeInputs(mockFetchPath: string): childProcess.SpawnSyncReturns<string> {
  return childProcess.spawnSync(process.execPath, [
    "--import",
    mockFetchPath,
    "--import",
    "tsx",
    path.join(repoRoot, "scripts", "update-runtime-input-lock.ts"),
  ], {
    cwd: repoRoot,
    encoding: "utf8",
    env: {
      ...process.env,
      // A fake `gpgv` (writeMockFetch): the mock archive is not signed by Ubuntu.
      PATH: `${path.join(tmp, "bin")}${path.delimiter}${process.env.PATH ?? ""}`,
      CI: "1",
    },
  });
}

function writeMockFetch(): string {
  const lock = JSON.parse(originalLock) as {
    apt: { packages: Record<string, string> };
    vm: {
      images: Record<string, { ref: string }>;
      debs: Record<string, { package: string; version: string; filename: string; sha256: string }>;
      darwinArm64: {
        rustStd: { url: string; sha256: string };
        bun: { url: string; sha256: string };
        debs: Record<string, { package: string; version: string; filename: string; sha256: string }>;
      };
    };
    images: Record<string, { ref: string }>;
    releaseArtifacts: {
      githubCli: {
        version: string;
        linuxAmd64Deb: { sha256: string };
        linuxArm64Deb: { sha256: string };
      };
    };
  };
  const manifestDigests = new Map<string, string>();
  for (const image of [...Object.values(lock.images), ...Object.values(lock.vm.images)]) {
    const [nameAndTag, digest] = image.ref.split("@");
    const tagIndex = nameAndTag.lastIndexOf(":");
    const tag = nameAndTag.slice(tagIndex + 1);
    const imageName = nameAndTag.slice(0, tagIndex);
    let repository = imageName;
    let registry = "registry-1.docker.io";
    if (imageName.includes("/")) {
      const [first, ...rest] = imageName.split("/");
      if (first.includes(".") || first.includes(":") || first === "localhost") {
        registry = first;
        repository = rest.join("/");
      } else {
        repository = imageName;
      }
    } else {
      repository = `library/${imageName}`;
    }
    manifestDigests.set(`https://${registry}/v2/${repository}/manifests/${tag}`, digest);
  }

  const checksums = [
    `${lock.releaseArtifacts.githubCli.linuxAmd64Deb.sha256}  gh_${lock.releaseArtifacts.githubCli.version}_linux_amd64.deb`,
    `${lock.releaseArtifacts.githubCli.linuxArm64Deb.sha256}  gh_${lock.releaseArtifacts.githubCli.version}_linux_arm64.deb`,
  ].join("\n");
  // The Ubuntu indexes offer exactly the locked debs, plus the kernel meta
  // package naming the locked kernel, so a refresh changes nothing.
  const abi = /^linux-image-(.+)-generic$/.exec(lock.vm.debs.kernelImage.package)?.[1];
  const stanzas = [
    ...Object.values(lock.vm.debs).map((d) => `Package: ${d.package}\nVersion: ${d.version}\nFilename: ${d.filename}\nSHA256: ${d.sha256}\n`),
    `Package: linux-image-generic\nVersion: ${lock.vm.debs.kernelImage.version}\nDepends: linux-image-${abi}-generic, linux-firmware\nFilename: pool/main/l/linux-meta/x.deb\nSHA256: ${"0".repeat(64)}\n`,
  ];
  const packagesBytes = gzipSync(stanzas.join("\n"));
  const packagesIndex = packagesBytes.toString("base64");
  const packagesSha = createHash("sha256").update(packagesBytes).digest("hex");
  const inReleases = Object.fromEntries(
    VM_UBUNTU_SUITES.map((suite) => [
      inReleaseUrl(suite),
      `Suite: ${suite}\nDate: ${new Date().toUTCString()}\nSHA256:\n ${packagesSha} ${packagesBytes.length} main/binary-amd64/Packages.gz\n ${packagesSha} ${packagesBytes.length} universe/binary-amd64/Packages.gz\n`,
    ]),
  );
  // The same for the darwin-arm64 inputs: the ports archive's arm64 index and the Rust channel manifest.
  const darwin = lock.vm.darwinArm64;
  const armAbi = /^linux-image-(.+)-generic$/.exec(darwin.debs.kernelImage.package)?.[1];
  const armBytes = gzipSync([
    ...Object.values(darwin.debs).map((d) => `Package: ${d.package}\nVersion: ${d.version}\nFilename: ${d.filename}\nSHA256: ${d.sha256}\n`),
    `Package: linux-image-generic\nVersion: ${darwin.debs.kernelImage.version}\nDepends: linux-image-${armAbi}-generic\nFilename: pool/main/l/linux-meta/x.deb\nSHA256: ${"0".repeat(64)}\n`,
  ].join("\n"));
  const armSha = createHash("sha256").update(armBytes).digest("hex");
  for (const suite of VM_UBUNTU_SUITES) {
    inReleases[inReleaseUrl(suite, VM_UBUNTU_PORTS_ARCHIVE)] = `Suite: ${suite}\nDate: ${new Date().toUTCString()}\nSHA256:\n ${armSha} ${armBytes.length} main/binary-arm64/Packages.gz\n ${armSha} ${armBytes.length} universe/binary-arm64/Packages.gz\n`;
  }
  // The Docker images' apt snapshot offers exactly the locked versions, for both architectures.
  const aptBytes = gzipSync(Object.entries(lock.apt.packages).map(([name, version]) => `Package: ${name}\nVersion: ${version}\n`).join("\n"));
  const aptSha = createHash("sha256").update(aptBytes).digest("hex");
  const aptFiles = ["amd64", "arm64"].flatMap((arch) => ["main", "universe"].map((c) => ` ${aptSha} ${aptBytes.length} ${c}/binary-${arch}/Packages.gz`)).join("\n");
  const rustVersion = /^rust:(\d+\.\d+\.\d+)/.exec(lock.vm.images.rust.ref)?.[1] as string;
  const channelToml = `[pkg.rust-std.target.aarch64-unknown-linux-musl]\navailable = true\nurl = "${darwin.rustStd.url}"\nhash = "${darwin.rustStd.sha256}"\n`;
  const channel = { url: rustChannelUrl(rustVersion), toml: channelToml, sha: createHash("sha256").update(channelToml).digest("hex") };
  // The Bun release's SHASUMS256.txt names the locked linux-aarch64 zip.
  const bunShasums = { url: darwin.bun.url.replace(/[^/]+$/, "SHASUMS256.txt"), text: `${"1".repeat(64)}  bun-linux-x64.zip\n${darwin.bun.sha256}  bun-linux-aarch64.zip\n` };
  // Fake gpgv: "verifies" by printing the signed file (`--output -`) and reporting the pinned key on stderr (`--status-fd 2`).
  fs.mkdirSync(path.join(tmp, "bin"));
  fs.writeFileSync(
    path.join(tmp, "bin", "gpgv"),
    `#!/usr/bin/env bash\nset -eu\nwhile [ "$#" -gt 1 ]; do shift; done\ncat "$1"\necho "[GNUPG:] VALIDSIG ${UBUNTU_ARCHIVE_KEY.fingerprint} 2026-11-23 0 0 4 0 1 10 01 ${UBUNTU_ARCHIVE_KEY.fingerprint}" >&2\n`,
    { mode: 0o755 },
  );
  const mockPath = path.join(tmp, "mock-fetch.mjs");
  fs.writeFileSync(mockPath, `
const manifestDigests = new Map(${JSON.stringify([...manifestDigests])});
const checksums = ${JSON.stringify(checksums)};
const packagesIndexUrls = ${JSON.stringify(packagesIndexUrls())};
const packagesIndex = ${JSON.stringify(packagesIndex)};
const inReleases = ${JSON.stringify(inReleases)};
const armIndexUrls = ${JSON.stringify(packagesIndexUrls(ARM64_PORTS_ARCHIVE))};
const armIndex = ${JSON.stringify(armBytes.toString("base64"))};
const channel = ${JSON.stringify(channel)};
const bunShasums = ${JSON.stringify(bunShasums)};
const aptIndex = ${JSON.stringify(aptBytes.toString("base64"))};
const aptFiles = ${JSON.stringify(aptFiles)};

globalThis.fetch = async (input, init = {}) => {
  const url = String(input);
  if (init.method === "HEAD" && manifestDigests.has(url)) {
    return new Response("", {
      status: 200,
      headers: { "docker-content-digest": manifestDigests.get(url) },
    });
  }
  if (url.endsWith("_checksums.txt")) {
    return new Response(checksums, { status: 200 });
  }
  if (Object.hasOwn(inReleases, url)) {
    return new Response(inReleases[url], { status: 200 });
  }
  if (packagesIndexUrls.includes(url)) {
    return new Response(Buffer.from(packagesIndex, "base64"), { status: 200 });
  }
  if (armIndexUrls.includes(url)) {
    return new Response(Buffer.from(armIndex, "base64"), { status: 200 });
  }
  const apt = /^https:\\/\\/snapshot\\.ubuntu\\.com\\/ubuntu\\/\\d{8}T\\d{6}Z\\/dists\\/(resolute[a-z-]*)\\/(.+)$/.exec(url);
  if (apt?.[2] === "InRelease") return new Response("Suite: " + apt[1] + "\\nDate: " + new Date().toUTCString() + "\\nSHA256:\\n" + aptFiles + "\\n", { status: 200 });
  if (apt) return new Response(Buffer.from(aptIndex, "base64"), { status: 200 });
  if (url === channel.url) return new Response(channel.toml, { status: 200 });
  if (url === channel.url + ".sha256") return new Response(channel.sha + "  channel.toml", { status: 200 });
  if (url === bunShasums.url) return new Response(bunShasums.text, { status: 200 });
  throw new Error("unexpected fetch " + url);
};
`);
  return mockPath;
}

function cleanRuntimeRootForTest(dir: string): void {
  if (!fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const entryPath = path.join(dir, entry.name);
    if (entry.isDirectory() && entry.name === "node_modules") continue;
    if (entry.isDirectory()) {
      cleanRuntimeRootForTest(entryPath);
      continue;
    }
    fs.rmSync(entryPath, { force: true });
  }
}

beforeEach(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-update-runtime-inputs-")));
  originalLock = fs.readFileSync(lockPath, "utf8");
  originalEmbeddedAssets = fs.readFileSync(embeddedAssetsPath, "utf8");
});

afterEach(() => {
  fs.writeFileSync(lockPath, originalLock);
  fs.writeFileSync(embeddedAssetsPath, originalEmbeddedAssets);
  cleanRuntimeRootForTest(runtimeRoot);
  fs.rmSync(tmp, { recursive: true, force: true });
});

describe("runtime input lock updater", () => {
  test("rebuilds runtime bundle before regenerating embedded assets", () => {
    cleanRuntimeRootForTest(runtimeRoot);
    const mockFetchPath = writeMockFetch();

    const result = runUpdateRuntimeInputs(mockFetchPath);

    expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
    expect(fs.existsSync(path.join(runtimeRoot, "runtime-inputs.lock.json"))).toBe(true);
    expect(fs.readFileSync(path.join(runtimeRoot, "runtime-inputs.lock.json"), "utf8")).toBe(fs.readFileSync(lockPath, "utf8"));
    expect(fs.readFileSync(embeddedAssetsPath, "utf8")).toContain(
      `"content": ${JSON.stringify(fs.readFileSync(lockPath, "utf8"))}`,
    );
    // Same digests, debs and apt versions in the indexes: only the apt snapshot moves.
    const snapshotLine = /"snapshot": "\d{8}T\d{6}Z"/;
    const updatedLock = fs.readFileSync(lockPath, "utf8");
    expect(updatedLock.replace(snapshotLine, "")).toBe(originalLock.replace(snapshotLine, ""));
    expect(result.stdout).toContain("changed: none");
    expect(result.stdout).toContain("release checklist: run `cargo audit`");
  });
});
