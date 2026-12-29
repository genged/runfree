import childProcess from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { gzipSync } from "node:zlib";

import { afterEach, describe, expect, test } from "vitest";

import {
  checkCargoLock,
  compareDebVersions,
  type Fetch,
  type Gpgv,
  gpgvInReleaseVerifier,
  inReleaseUrl,
  type InReleaseVerifier,
  packagesIndexUrls,
  refreshDarwinArm64Inputs,
  refreshVmDebs,
  rustChannelUrl,
  rustStdFromChannel,
  runGpgv,
  UBUNTU_ARCHIVE_KEY,
  ubuntuSnapshotId,
} from "./vm-input-refresh.ts";
import { VM_UBUNTU_SUITES } from "./vm-parts.ts";

const repoRoot = path.resolve(new URL("..", import.meta.url).pathname);
const lockText = fs.readFileSync(path.join(repoRoot, "packages/agent-runtime/runtime-inputs.lock.json"), "utf8");
type Deb = { package: string; version: string; filename: string; sha256: string };
const lock = () => JSON.parse(lockText) as { vm: { ubuntuArchive: { url: string }; debs: Record<string, Deb> } };

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

const stanza = (d: Deb, depends = "") =>
  `Package: ${d.package}\nVersion: ${d.version}\n${depends === "" ? "" : `Depends: ${depends}\n`}Filename: ${d.filename}\nSHA256: ${d.sha256}\n`;
const sha = (c: string) => c.repeat(64);

const SNAPSHOT_URL = /^https:\/\/snapshot\.ubuntu\.com\/ubuntu\/\d{8}T\d{6}Z(?=\/)/;
/** The snapshot URL without its date, which follows the clock; any other host stays as it is and is not served. */
const undated = (url: string) => url.replace(SNAPSHOT_URL, "SNAPSHOT");
const NOW = new Date();
const NEW_SNAPSHOT = `https://snapshot.ubuntu.com/ubuntu/${ubuntuSnapshotId(NOW)}`;

const sha256 = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");
const SIGNED = "-----FAKE SIGNED-----\n";

/** Stands in for gpgv: accepts only text carrying the fake signature marker. */
const fakeVerify: InReleaseVerifier = (bytes, label) => {
  const text = bytes.toString("utf8");
  if (!text.startsWith(SIGNED)) throw new Error(`${label}: signature check failed (fake)`);
  return text.slice(SIGNED.length);
};

type ArchiveOptions = { release?: (suite: string, text: string) => string; packages?: (body: Buffer) => Buffer };

/**
 * Serves one signed InRelease per suite listing the SHA-256 of the same
 * Packages.gz for every component, and that index; records the URLs.
 */
function archive(debs: readonly Deb[], kernelAbi: string, kernelVersion: string, options: ArchiveOptions = {}): Fetch & { urls: string[] } {
  const meta = stanza(
    { package: "linux-image-generic", version: kernelVersion, filename: "pool/main/l/linux-meta/m.deb", sha256: sha("0") },
    `linux-image-${kernelAbi}-generic, linux-firmware`,
  );
  const body = gzipSync([...debs.map((d) => stanza(d)), meta].join("\n"));
  const release = (suite: string) => {
    const text = `Origin: Ubuntu\nSuite: ${suite}\nDate: ${new Date(Date.now() - 86_400_000).toUTCString()}\nSHA256:\n ${sha256(body)} ${body.length} main/binary-amd64/Packages.gz\n ${sha256(body)} ${body.length} universe/binary-amd64/Packages.gz\n`;
    return SIGNED + (options.release?.(suite, text) ?? text);
  };
  const served = options.packages?.(body) ?? body;
  const ok = (b: Buffer | string) => ({ ok: true, status: 200, arrayBuffer: async () => new Uint8Array(Buffer.from(b)).buffer });
  const f = Object.assign(
    async (url: string) => {
      f.urls.push(url);
      const suite = VM_UBUNTU_SUITES.find((x) => inReleaseUrl(x, "SNAPSHOT") === undated(url));
      if (suite !== undefined) return ok(release(suite));
      if (!packagesIndexUrls({ archive: "SNAPSHOT", arch: "amd64" }).includes(undated(url))) return { ok: false, status: 404, arrayBuffer: async () => new ArrayBuffer(0) };
      return ok(served);
    },
    { urls: [] as string[] },
  );
  return f;
}

const kernel = (abi: string, upload: string): Deb[] => [
  { package: `linux-image-${abi}-generic`, version: `${abi}.${upload}`, filename: `pool/main/l/linux-signed/linux-image-${abi}-generic_${abi}.${upload}_amd64.deb`, sha256: sha("1") },
  { package: `linux-modules-${abi}-generic`, version: `${abi}.${upload}`, filename: `pool/main/l/linux/linux-modules-${abi}-generic_${abi}.${upload}_amd64.deb`, sha256: sha("2") },
];

test("the snapshot ID is a finished hour, across a day boundary", () => {
  expect(ubuntuSnapshotId(new Date("2027-01-01T00:10:00Z"))).toBe("20261231T230000Z");
});

describe("Debian version order", () => {
  test.each([
    ["1.10.0-1ubuntu0.1", "1.10.0-1", 1],
    ["6.8.0-151.151", "6.8.0-31.31", 1],
    ["14.2.0-4ubuntu2~24.04.1", "14-20240412-0ubuntu1", 1],
    ["1:1.36.1-6ubuntu3.1", "1:1.36.1-6ubuntu3", 1],
    ["1:1.0", "2.0", 1],
    ["1.0~rc1", "1.0", -1],
    ["2.39-0ubuntu8.12", "2.39-0ubuntu8.12", 0],
    ["2.15+dfsg-1ubuntu2.1", "2.15+dfsg-1ubuntu2", 1],
    ["1.5.5+dfsg2-2build1.1", "1.5.5+dfsg2-2build1", 1],
  ])("%s vs %s", (a, b, sign) => {
    expect(Math.sign(compareDebVersions(a, b))).toBe(sign);
    expect(Math.sign(compareDebVersions(b, a))).toBe(sign === 0 ? 0 : -sign);
  });
});

describe("VM deb refresh (review S13)", () => {
  test("an index offering exactly the locked debs changes nothing", async () => {
    const l = lock();
    const abi = /^linux-image-(.+)-generic$/.exec(l.vm.debs.kernelImage?.package ?? "")?.[1] as string;
    const result = await refreshVmDebs(l as never, archive(Object.values(l.vm.debs), abi, l.vm.debs.kernelImage?.version as string), fakeVerify);
    expect(result.changed).toEqual([]);
    expect(l).toEqual(lock());
  });

  test("a newer kernel ABI moves image and modules together; newer library revisions are taken", async () => {
    const l = lock();
    const others = Object.entries(l.vm.debs).filter(([role]) => !role.startsWith("kernel")).map(([, d]) => d);
    const libc = { package: "libc6", version: "2.39-0ubuntu8.14", filename: "pool/main/g/glibc/libc6_2.39-0ubuntu8.14_amd64.deb", sha256: sha("3") };
    const index = archive([...others, ...kernel("6.8.0-155", "155"), ...kernel("6.8.0-160", "160"), libc], "6.8.0-160", "6.8.0-160.160");
    const result = await refreshVmDebs(l as never, index, fakeVerify, NOW);
    expect(l.vm.debs.kernelImage?.package).toBe("linux-image-6.8.0-160-generic");
    expect(l.vm.debs.kernelModules?.package).toBe("linux-modules-6.8.0-160-generic");
    expect(l.vm.debs.kernelModules?.version).toBe("6.8.0-160.160");
    expect(l.vm.debs.libc6).toEqual(libc);
    expect(result.changed).toEqual([
      "vm deb kernelImage linux-image-6.8.0-160-generic 6.8.0-160.160",
      "vm deb kernelModules linux-modules-6.8.0-160-generic 6.8.0-160.160",
      "vm deb libc6 libc6 2.39-0ubuntu8.14",
    ]);
    // The locked snapshot is the one the indexes came from, so it has the new files.
    expect(l.vm.ubuntuArchive.url).toBe(NEW_SNAPSHOT);
    expect(index.urls.every((u) => u.startsWith(`${NEW_SNAPSHOT}/dists/noble`))).toBe(true);
  });

  test("the proxy image's inputs move with the index too (WP2.8, S13)", async () => {
    const l = lock();
    const abi = /^linux-image-(.+)-generic$/.exec(l.vm.debs.kernelImage?.package ?? "")?.[1] as string;
    const newer = { package: "util-linux", version: "2.39.3-9ubuntu6.8", filename: "pool/main/u/util-linux/util-linux_2.39.3-9ubuntu6.8_amd64.deb", sha256: sha("5") };
    const result = await refreshVmDebs(l as never, archive([...Object.values(l.vm.debs), newer], abi, l.vm.debs.kernelImage?.version as string), fakeVerify);
    expect(l.vm.debs.utilLinux).toEqual(newer);
    expect(result.changed).toEqual(["vm deb utilLinux util-linux 2.39.3-9ubuntu6.8"]);
  });

  test("a newer virtiofsd upstream is reported, not taken (review S12)", async () => {
    const l = lock();
    const abi = /^linux-image-(.+)-generic$/.exec(l.vm.debs.kernelImage?.package ?? "")?.[1] as string;
    const newer = { package: "virtiofsd", version: "1.13.0-1", filename: "pool/universe/r/rust-virtiofsd/virtiofsd_1.13.0-1_amd64.deb", sha256: sha("4") };
    const result = await refreshVmDebs(l as never, archive([...Object.values(l.vm.debs), newer], abi, l.vm.debs.kernelImage?.version as string), fakeVerify);
    expect(l.vm.debs.virtiofsd?.version).toBe("1.10.0-1ubuntu0.1");
    expect(result.notes).toEqual([expect.stringMatching(/virtiofsd 1.13.0-1 is available but not taken/)]);
  });

  test.each([
    ["a missing package", (debs: Deb[]) => debs.filter((d) => d.package !== "libcap-ng0"), /no libcap-ng0/],
    ["no util-linux for the proxy image's setpriv (WP2.8)", (debs: Deb[]) => debs.filter((d) => d.package !== "util-linux"), /no util-linux for vm.debs.utilLinux/],
    ["no squashfs-tools to make the proxy image (WP2.8)", (debs: Deb[]) => debs.filter((d) => d.package !== "squashfs-tools"), /no squashfs-tools for vm.debs.squashfsTools/],
    ["kernel modules missing for the new ABI", (debs: Deb[]) => [...debs, kernel("6.8.0-160", "160")[0] as Deb], /no linux-modules-6.8.0-160-generic/],
    ["an entry whose file is another version", (debs: Deb[]) => debs.map((d) => (d.package === "zstd" ? { ...d, filename: d.filename.replace("_amd64", "x_amd64") } : d)), /unexpected file/],
    ["an entry with a malformed hash", (debs: Deb[]) => debs.map((d) => (d.package === "cpio" ? { ...d, sha256: "nothex" } : d)), /sha256/],
  ])("%s refuses and leaves the lock as it was", async (_label, change, message) => {
    const l = lock();
    const meta = /linux-modules-6\.8\.0-160/.test(String(message)) ? ["6.8.0-160", "6.8.0-160.160"] : [/^linux-image-(.+)-generic$/.exec(l.vm.debs.kernelImage?.package ?? "")?.[1] as string, l.vm.debs.kernelImage?.version as string];
    await expect(refreshVmDebs(l as never, archive(change(Object.values(lock().vm.debs)), meta[0] as string, meta[1] as string), fakeVerify)).rejects.toThrow(message);
    expect(l).toEqual(lock());
  });

  test("an index that cannot be fetched refuses", async () => {
    const failing: Fetch = async () => ({ ok: false, status: 503, arrayBuffer: async () => new ArrayBuffer(0) });
    await expect(refreshVmDebs(lock() as never, failing, fakeVerify)).rejects.toThrow(/HTTP 503/);
  });
});

describe("VM deb refresh trusts the archive signature, not TLS (review F1)", () => {
  const same = () => {
    const l = lock();
    const abi = /^linux-image-(.+)-generic$/.exec(l.vm.debs.kernelImage?.package ?? "")?.[1] as string;
    return { l, args: [Object.values(l.vm.debs), abi, l.vm.debs.kernelImage?.version as string] as const };
  };
  const evil = { package: "libc6", version: "9.99-0ubuntu1", filename: "pool/main/g/glibc/libc6_9.99-0ubuntu1_amd64.deb", sha256: sha("e") };

  test.each<[string, ArchiveOptions | undefined, InReleaseVerifier | undefined, RegExp]>([
    ["an InRelease whose signature does not verify", undefined, (_b, label) => {
      throw new Error(`${label}: signature check failed (gpgv exit 1)`);
    }, /signature check failed/],
    ["a Packages.gz that differs from the signed SHA-256", { packages: () => gzipSync(stanza(evil)) }, undefined, /does not match the signed Release/],
    ["a Packages.gz with the signed hash but extra bytes", { packages: (b) => Buffer.concat([b, Buffer.from("x")]) }, undefined, /does not match the signed Release/],
    ["a signed Release of another suite (replay)", { release: (_s, t) => t.replace(/^Suite: .*$/m, "Suite: noble") }, undefined, /not noble-updates/],
    ["an expired signed Release", { release: (_s, t) => `Valid-Until: Sat, 01 Jan 2000 00:00:00 UTC\n${t}` }, undefined, /expired/],
    ["a signed noble-updates older than 14 days (replay, review R4)", { release: (s, t) => (s === "noble-updates" ? t.replace(/^Date: .*$/m, `Date: ${new Date(Date.now() - 15 * 86_400_000).toUTCString()}`) : t) }, undefined, /noble-updates\/InRelease: signed Release is dated .* more than 14 days old/],
    ["a signed Release without a Date (review R4)", { release: (_s, t) => t.replace(/^Date: .*\n/m, "") }, undefined, /has no valid Date/],
    ["a signed Release without the index", { release: (_s, t) => t.replace(/^ .* universe\/.*$/m, "") }, undefined, /lists no SHA-256 for universe/],
  ])("%s refuses and leaves the lock as it was", async (_label, options, verify, message) => {
    const { l, args } = same();
    await expect(refreshVmDebs(l as never, archive(...args, options), verify ?? fakeVerify)).rejects.toThrow(message);
    expect(l).toEqual(lock());
  });

  test("the frozen release pocket may carry its release-day Date (review R4)", async () => {
    const { l, args } = same();
    const old = { release: (s: string, t: string) => (s === "noble" ? t.replace(/^Date: .*$/m, "Date: Thu, 25 Apr 2024 15:10:33 UTC") : t) };
    expect((await refreshVmDebs(l as never, archive(...args, old), fakeVerify)).changed).toEqual([]);
  });

  test("a fresh signed index that would move a locked deb back refuses (replay older than the lock, review R4)", async () => {
    const { l } = same();
    const abi = /^linux-image-(.+)-generic$/.exec(l.vm.debs.kernelImage?.package ?? "")?.[1] as string;
    const older = Object.values(l.vm.debs).map((d) => (d.package === "zstd" ? { ...d, version: "1.0-1", filename: "pool/main/libz/libzstd/zstd_1.0-1_amd64.deb" } : d));
    await expect(refreshVmDebs(l as never, archive(older, abi, l.vm.debs.kernelImage?.version as string), fakeVerify)).rejects.toThrow(/vm.debs.zstd would move back from .* to 1.0-1/);
    expect(l).toEqual(lock());
  });

  test("only the signed text is read: an unsigned SHA256 list in front of the signature is ignored", async () => {
    const { l, args } = same();
    // The fetched bytes carry a forged list; the verifier returns only what was signed.
    const verify: InReleaseVerifier = (bytes, label) => fakeVerify(Buffer.from(bytes.toString("utf8").replace(/^Forged:[\s\S]*?\n(?=-----FAKE)/, "")), label);
    const fetcher = archive(...args);
    const forging: Fetch = async (url) => {
      const r = await fetcher(url);
      if (!url.endsWith("/InRelease")) return r;
      const text = Buffer.from(await r.arrayBuffer()).toString("utf8");
      return { ok: true, status: 200, arrayBuffer: async () => new Uint8Array(Buffer.from(`Forged: yes\nSHA256:\n ${sha("f")} 1 main/binary-amd64/Packages.gz\n${text}`)).buffer };
    };
    expect((await refreshVmDebs(l as never, forging, verify)).changed).toEqual([]);
  });
});

describe("gpgv InRelease check", () => {
  const tmpdir = () => {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), "rf-gpgv-test-"));
    dirs.push(d);
    return d;
  };
  const neverRuns: Gpgv = () => {
    throw new Error("gpgv must not run");
  };

  test("the committed keyring is the pinned Ubuntu 2018 archive key", () => {
    expect(sha256(fs.readFileSync(UBUNTU_ARCHIVE_KEY.keyring))).toBe(UBUNTU_ARCHIVE_KEY.sha256);
    expect(UBUNTU_ARCHIVE_KEY.fingerprint).toBe("F6ECB3762474EDA9D21B7022871920D1991BC93C");
  });

  test("a keyring that is not the pinned file refuses before gpgv runs", () => {
    const keyring = path.join(tmpdir(), "k.gpg");
    fs.writeFileSync(keyring, Buffer.concat([fs.readFileSync(UBUNTU_ARCHIVE_KEY.keyring), Buffer.from([0])]));
    const verify = gpgvInReleaseVerifier({ ...UBUNTU_ARCHIVE_KEY, keyring }, neverRuns);
    expect(() => verify(Buffer.from("x"), "InRelease")).toThrow(/pinned/);
  });

  test.each<[string, number, string]>([
    ["gpgv fails", 1, `[GNUPG:] BADSIG 871920D1991BC93C x\n`],
    ["gpgv passes with no valid signature", 0, `[GNUPG:] NEWSIG\n`],
    ["a valid signature by another key", 0, `[GNUPG:] VALIDSIG ${"A".repeat(40)} 2026-11-23 0 0 4 0 1 10 01 ${"A".repeat(40)}\n`],
    ["a second valid signature by another key", 0, `[GNUPG:] VALIDSIG ${UBUNTU_ARCHIVE_KEY.fingerprint} x 0 0 4 0 1 10 01 ${UBUNTU_ARCHIVE_KEY.fingerprint}\n[GNUPG:] VALIDSIG ${"B".repeat(40)} x 0 0 4 0 1 10 01 ${"B".repeat(40)}\n`],
  ])("%s: refused", (_label, status, statusText) => {
    const gpgv: Gpgv = ({ signed }) => {
      return { status, statusText, signedText: fs.readFileSync(signed, "utf8") };
    };
    expect(() => gpgvInReleaseVerifier(UBUNTU_ARCHIVE_KEY, gpgv)(Buffer.from("Suite: noble\n"), "InRelease")).toThrow(/signature check failed/);
  });

  test("gpgv gets the hashed keyring copy and the plaintext it wrote is returned", () => {
    const seen: string[] = [];
    const gpgv: Gpgv = ({ keyring, signed }) => {
      seen.push(sha256(fs.readFileSync(keyring)));
      return {
        status: 0,
        statusText: `[GNUPG:] VALIDSIG x y 0 0 4 0 1 10 01 ${UBUNTU_ARCHIVE_KEY.fingerprint}\n`,
        signedText: `signed part of ${fs.readFileSync(signed, "utf8")}`,
      };
    };
    expect(gpgvInReleaseVerifier(UBUNTU_ARCHIVE_KEY, gpgv)(Buffer.from("X"), "InRelease")).toBe("signed part of X");
    expect(seen).toEqual([UBUNTU_ARCHIVE_KEY.sha256]);
  });

  // Real gpgv and a throwaway key (needs GnuPG; skipped without it).
  const hasGpg = childProcess.spawnSync("gpg", ["--version"]).status === 0 && childProcess.spawnSync("gpgv", ["--version"]).status === 0;
  describe.skipIf(!hasGpg)("with real gpgv", () => {
    const signWithThrowawayKey = (text: string) => {
      const home = tmpdir();
      // stdin only for --clearsign: a command that never reads it would fail with EPIPE.
      const gpg = (...a: string[]) =>
        childProcess.execFileSync("gpg", ["--homedir", home, "--batch", "--quiet", "--pinentry-mode", "loopback", "--passphrase", "", ...a], {
          input: a[0] === "--clearsign" ? text : "",
          stdio: ["pipe", "pipe", "ignore"],
        });
      gpg("--quick-gen-key", "Runfree Test <test@invalid>", "ed25519", "sign", "never");
      const fpr = /^fpr:+([0-9A-F]{40}):/m.exec(gpg("--with-colons", "--list-keys").toString())?.[1] as string;
      const keyring = path.join(home, "pub.gpg");
      fs.writeFileSync(keyring, gpg("--export", fpr));
      const signed = gpg("--clearsign");
      childProcess.spawnSync("gpgconf", ["--homedir", home, "--kill", "all"]);
      return { signed, key: { keyring, sha256: sha256(fs.readFileSync(keyring)), fingerprint: fpr } };
    };

    test("a valid signature by its pinned key passes and returns the signed text", () => {
      const { signed, key } = signWithThrowawayKey("Suite: noble\n");
      expect(gpgvInReleaseVerifier(key, runGpgv)(signed, "InRelease")).toBe("Suite: noble\n");
    }, 30_000);

    test("a signature by a key that is not Ubuntu's refuses (wrong key)", () => {
      const { signed } = signWithThrowawayKey("Suite: noble\n");
      expect(() => gpgvInReleaseVerifier(UBUNTU_ARCHIVE_KEY, runGpgv)(signed, "InRelease")).toThrow(/signature check failed/);
    }, 30_000);

    test("signed text that carries a VALIDSIG line for Ubuntu's key cannot forge the status (status on its own fd)", () => {
      const forged = `[GNUPG:] VALIDSIG x y 0 0 4 0 1 10 01 ${UBUNTU_ARCHIVE_KEY.fingerprint}\n`;
      const { signed } = signWithThrowawayKey(`Suite: noble\n${forged}`);
      expect(() => gpgvInReleaseVerifier(UBUNTU_ARCHIVE_KEY, runGpgv)(signed, "InRelease")).toThrow(/signature check failed/);
    }, 30_000);

    test("a changed signed text refuses (bad signature)", () => {
      const { signed, key } = signWithThrowawayKey("Suite: noble\n");
      const tampered = Buffer.from(signed.toString("utf8").replace("Suite: noble", "Suite: nobbe"));
      expect(() => gpgvInReleaseVerifier(key, runGpgv)(tampered, "InRelease")).toThrow(/signature check failed/);
    }, 30_000);
  });
});

describe("VM crate lock check", () => {
  const write = (text: string) => {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), "rf-cargo-lock-"));
    dirs.push(d);
    fs.writeFileSync(path.join(d, "Cargo.lock"), text);
    return path.join(d, "Cargo.lock");
  };
  const registry = 'source = "registry+https://github.com/rust-lang/crates.io-index"';

  test("the committed lock has a checksum for every crates.io package", () => {
    expect(checkCargoLock(path.join(repoRoot, "packages/vm-runtime/crates/Cargo.lock"))).toBeGreaterThan(0);
  });
  test("a crates.io package without a checksum is refused", () => {
    expect(() => checkCargoLock(write(`version = 3\n\n[[package]]\nname = "libc"\nversion = "0.2.191"\n${registry}\n`))).toThrow(/no checksum/);
  });
  test("a crate from a git source is refused", () => {
    expect(() => checkCargoLock(write(`version = 3\n\n[[package]]\nname = "x"\nversion = "1.0.0"\nsource = "git+https://example.com/x#abc"\n`))).toThrow(/outside crates.io/);
  });
});

describe("darwin-arm64 input refresh (plan phase M; S13)", () => {
  type DarwinLock = {
    images: Record<string, { ref: string }>;
    vm: {
      images: Record<string, { ref: string }>;
      ubuntuArchive: { url: string };
      debs: Record<string, Deb>;
      darwinArm64: { ubuntuArchive: { url: string }; rustStd: { target: string; url: string; sha256: string }; bun: { target: string; url: string; sha256: string }; debs: Record<string, Deb> };
    };
  };
  const dlock = () => JSON.parse(lockText) as DarwinLock;
  const rustVersion = () => /^rust:(\d+\.\d+\.\d+)/.exec(dlock().vm.images.rust.ref)?.[1] as string;
  const channel = (url: string, hash: string, available = true) =>
    `manifest-version = "2"\n[pkg.rust-std.target.aarch64-unknown-linux-gnu]\navailable = true\nurl = "https://x/gnu.tar.gz"\nhash = "${sha("9")}"\n\n[pkg.rust-std.target.aarch64-unknown-linux-musl]\navailable = ${available}\nurl = "${url}"\nhash = "${hash}"\nxz_url = "${url.replace(".gz", ".xz")}"\nxz_hash = "${sha("8")}"\n\n[pkg.rust-std.target.x86_64-unknown-linux-musl]\navailable = true\n`;

  const bunVersion = () => /^oven\/bun:(\d+\.\d+\.\d+)/.exec(dlock().images.bun?.ref ?? "")?.[1] as string;
  const bunShasums = (aarch64: string) => `${sha("a")}  bun-linux-x64.zip\n${aarch64}  bun-linux-aarch64.zip\n${sha("b")}  bun-darwin-aarch64.zip\n`;
  /** The archive snapshot (arm64 indexes, same fake signature), the Rust channel manifest and its .sha256, and the Bun release's SHASUMS256.txt. */
  function ports(debs: readonly Deb[], abi: string, kernelVersion: string, toml: string, published?: string, bunText?: string): Fetch & { urls: string[] } {
    const meta = stanza({ package: "linux-image-generic", version: kernelVersion, filename: "pool/main/l/linux-meta/m.deb", sha256: sha("0") }, `linux-image-${abi}-generic, linux-modules-extra-${abi}-generic`);
    const body = gzipSync([...debs.map((d) => stanza(d)), meta].join("\n"));
    const release = (suite: string) =>
      `${SIGNED}Origin: Ubuntu\nSuite: ${suite}\nDate: ${new Date(Date.now() - 86_400_000).toUTCString()}\nSHA256:\n ${sha256(body)} ${body.length} main/binary-arm64/Packages.gz\n ${sha256(body)} ${body.length} universe/binary-arm64/Packages.gz\n`;
    const ok = (b: Buffer | string) => ({ ok: true, status: 200, arrayBuffer: async () => new Uint8Array(Buffer.from(b)).buffer });
    const chan = rustChannelUrl(rustVersion());
    const f = Object.assign(
      async (url: string) => {
        f.urls.push(url);
        const suite = VM_UBUNTU_SUITES.find((x) => inReleaseUrl(x, "SNAPSHOT") === undated(url));
        if (suite !== undefined) return ok(release(suite));
        if (packagesIndexUrls({ archive: "SNAPSHOT", arch: "arm64" }).includes(undated(url))) return ok(body);
        if (url === chan) return ok(toml);
        if (url === `${chan}.sha256`) return ok(`${published ?? sha256(toml)}  channel-rust-${rustVersion()}.toml\n`);
        if (url === `https://github.com/oven-sh/bun/releases/download/bun-v${bunVersion()}/SHASUMS256.txt`) return ok(bunText ?? bunShasums(dlock().vm.darwinArm64.bun.sha256));
        return { ok: false, status: 404, arrayBuffer: async () => new ArrayBuffer(0) };
      },
      { urls: [] as string[] },
    );
    return f;
  }
  const arm64Kernel = (abi: string, upload: string): Deb[] => kernel(abi, upload).map((d) => ({ ...d, filename: d.filename.replace("_amd64", "_arm64") }));
  const locked = () => {
    const l = dlock();
    const d = l.vm.darwinArm64;
    const abi = /^linux-image-(.+)-generic$/.exec(d.debs.kernelImage?.package ?? "")?.[1] as string;
    return { l, d, abi, toml: channel(d.rustStd.url, d.rustStd.sha256) };
  };

  test("the locked arm64 debs and rust-std change nothing, and every index is an arm64 one from a snapshot", async () => {
    const { l, d, abi, toml } = locked();
    const f = ports(Object.values(d.debs), abi, d.debs.kernelImage?.version as string, toml);
    expect((await refreshDarwinArm64Inputs(l as never, f, fakeVerify)).changed).toEqual([]);
    expect(l).toEqual(dlock());
    expect(f.urls.filter((u) => u.includes("/dists/")).every((u) => SNAPSHOT_URL.test(u) && !u.includes("amd64"))).toBe(true);
  });

  test("a newer arm64 kernel ABI moves image and modules together; a new rust-std hash is taken", async () => {
    const { l, d } = locked();
    const others = ["busybox", "libc6", "libcapNg0", "utilLinux", "e2fsprogs", "libext2fs2", "libcomErr2", "libblkid1", "libuuid1"].map((role) => d.debs[role] as Deb);
    const index = ports([...others, ...arm64Kernel("6.8.0-160", "160")], "6.8.0-160", "6.8.0-160.160", channel(d.rustStd.url, sha("7")));
    const r = await refreshDarwinArm64Inputs(l as never, index, fakeVerify, NOW);
    expect(l.vm.darwinArm64.debs.kernelImage?.package).toBe("linux-image-6.8.0-160-generic");
    expect(l.vm.darwinArm64.debs.kernelModules?.version).toBe("6.8.0-160.160");
    expect(l.vm.darwinArm64.rustStd.sha256).toBe(sha("7"));
    expect(r.changed).toContain(`vm darwinArm64 rust-std ${rustVersion()} aarch64-unknown-linux-musl`);
    expect(l.vm.darwinArm64.ubuntuArchive.url).toBe(NEW_SNAPSHOT);
    // The linux-x64 inputs never move with it.
    expect(l.vm.ubuntuArchive).toEqual(lock().vm.ubuntuArchive);
    expect(l.vm.debs).toEqual(dlock().vm.debs);
  });

  test.each([
    ["an unsigned InRelease", (f: Fetch): Fetch => async (url) => {
      const r = await f(url);
      if (!url.endsWith("/InRelease")) return r;
      const text = Buffer.from(await r.arrayBuffer()).toString("utf8").replace(SIGNED, "");
      return { ok: true, status: 200, arrayBuffer: async () => new Uint8Array(Buffer.from(text)).buffer };
    }, undefined, /signature check failed/],
    ["a channel manifest that does not match its .sha256", (f: Fetch) => f, sha("6"), /does not match its published \.sha256.*refusing/],
  ])("%s is refused before the lock changes", async (_label, wrap, published, message) => {
    const { l, d, abi, toml } = locked();
    const f = ports(Object.values(d.debs), abi, d.debs.kernelImage?.version as string, toml, published);
    await expect(refreshDarwinArm64Inputs(l as never, wrap(f), fakeVerify)).rejects.toThrow(message);
    expect(l).toEqual(dlock());
  });

  test("an arm64 deb moving back to a lower version is refused (a replayed older index)", async () => {
    const { l, d, abi, toml } = locked();
    const old = { ...(d.debs.busybox as Deb), version: "1:1.36.1-6ubuntu3", filename: "pool/main/b/busybox/busybox-static_1.36.1-6ubuntu3_arm64.deb" };
    const rest = ["kernelImage", "kernelModules", "libc6", "libcapNg0", "utilLinux", "e2fsprogs", "libext2fs2", "libcomErr2", "libblkid1", "libuuid1"].map((role) => d.debs[role] as Deb);
    const f = ports([...rest, old], abi, d.debs.kernelImage?.version as string, toml);
    await expect(refreshDarwinArm64Inputs(l as never, f, fakeVerify)).rejects.toThrow(/would move back .*refusing/);
    expect(l).toEqual(dlock());
  });

  test("the Bun linux-aarch64 zip of images.bun's release is pinned from its SHASUMS256.txt; a new hash is taken", async () => {
    const { l, d, abi, toml } = locked();
    const f = ports(Object.values(d.debs), abi, d.debs.kernelImage?.version as string, toml, undefined, bunShasums(sha("c")));
    const r = await refreshDarwinArm64Inputs(l as never, f, fakeVerify);
    expect(l.vm.darwinArm64.bun).toEqual({ target: "linux-aarch64", url: `https://github.com/oven-sh/bun/releases/download/bun-v${bunVersion()}/bun-linux-aarch64.zip`, sha256: sha("c") });
    expect(r.changed).toEqual([`vm darwinArm64 bun ${bunVersion()} linux-aarch64`]);
  });

  test.each([
    ["no line for the zip", `${sha("a")}  bun-linux-x64.zip\n`, /no line for bun-linux-aarch64.zip/],
    ["two lines for the zip", `${sha("a")}  bun-linux-aarch64.zip\n${sha("d")}  bun-linux-aarch64.zip\n`, /more than one line for bun-linux-aarch64.zip/],
    ["a release without SHASUMS256.txt", undefined, /Bun SHASUMS256.txt lookup failed .*HTTP 404/],
  ])("a Bun SHASUMS256.txt with %s is refused before the lock changes", async (_label, text, message) => {
    const { l, d, abi, toml } = locked();
    const base = ports(Object.values(d.debs), abi, d.debs.kernelImage?.version as string, toml, undefined, text);
    const f: Fetch = text === undefined ? async (url) => (url.endsWith("/SHASUMS256.txt") ? { ok: false, status: 404, arrayBuffer: async () => new ArrayBuffer(0) } : base(url)) : base;
    await expect(refreshDarwinArm64Inputs(l as never, f, fakeVerify)).rejects.toThrow(message);
    expect(l).toEqual(dlock());
  });

  test("the channel manifest's rust-std entry: the .tar.gz url and hash of exactly that target; unavailable is refused", () => {
    const toml = channel("https://static.rust-lang.org/dist/2026-11-12/rust-std-1.100.0-aarch64-unknown-linux-musl.tar.gz", sha("5"));
    expect(rustStdFromChannel(toml, "aarch64-unknown-linux-musl")).toEqual({
      url: "https://static.rust-lang.org/dist/2026-11-12/rust-std-1.100.0-aarch64-unknown-linux-musl.tar.gz",
      sha256: sha("5"),
    });
    expect(() => rustStdFromChannel(channel("https://x/y.tar.gz", sha("5"), false), "aarch64-unknown-linux-musl")).toThrow(/not available/);
    expect(() => rustStdFromChannel(toml, "riscv64gc-unknown-linux-musl")).toThrow(/has no \[pkg.rust-std.target.riscv64gc/);
  });
});
