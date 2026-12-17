import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, test } from "vitest";

const repoRoot = path.resolve(new URL("..", import.meta.url).pathname);

let tmp: string;
let fakeBin: string;
let fakeLog: string;
let fakeManifest: string;
let fakeArchive: string;
let fakeVmArchive: string;

function writeExecutable(filePath: string, content: string): void {
  fs.writeFileSync(filePath, content);
  fs.chmodSync(filePath, 0o755);
}

function installFakeTools(): void {
  writeExecutable(path.join(fakeBin, "uname"), `#!/usr/bin/env bash
set -euo pipefail
case "\${1:-}" in
  -s) printf '%s\n' "\${RUNFREE_FAKE_UNAME_S:-Darwin}" ;;
  -m) printf '%s\n' "\${RUNFREE_FAKE_UNAME_M:-arm64}" ;;
  *) exit 1 ;;
esac
`);

  // musl's ldd prints its banner to stderr and exits nonzero; glibc's exits 0.
  writeExecutable(path.join(fakeBin, "ldd"), `#!/usr/bin/env bash
if [ "\${RUNFREE_FAKE_LIBC:-glibc}" = "musl" ]; then
  printf 'musl libc (aarch64)\nVersion 1.2.5\n' >&2
  exit 1
fi
printf 'ldd (Ubuntu GLIBC 2.39-0ubuntu8) 2.39\n'
`);

  writeExecutable(path.join(fakeBin, "curl"), `#!/usr/bin/env bash
set -euo pipefail
out=""
url=""
while [ "$#" -gt 0 ]; do
  case "\${1:-}" in
    -o)
      out="\${2:-}"
      shift 2
      ;;
    -* )
      shift
      ;;
    *)
      url="\${1:-}"
      shift
      ;;
  esac
done
[ -n "$out" ] || { printf 'fake curl missing -o\n' >&2; exit 1; }
[ -n "$url" ] || { printf 'fake curl missing url\n' >&2; exit 1; }
printf '%s\n' "$url" >> "$RUNFREE_FAKE_LOG"
case "$url" in
  *api.github.com*)
    printf '{"tag_name":"v0.2.0"}\n' > "$out"
    ;;
  *.sha256)
    cp "$RUNFREE_FAKE_MANIFEST" "$out"
    ;;
  *.tar.gz)
    case "$url" in
      *linux-x64*) cp "\${RUNFREE_FAKE_VM_ARCHIVE:-$RUNFREE_FAKE_ARCHIVE}" "$out" ;;
      *) cp "$RUNFREE_FAKE_ARCHIVE" "$out" ;;
    esac
    ;;
  *)
    printf 'unexpected fake curl url: %s\n' "$url" >&2
    exit 1
    ;;
esac
`);

  // Hashes for real (the archives are real), unless a test forces a value.
  const checksumTool = `#!/usr/bin/env bash
set -euo pipefail
if [ "\${1:-}" = "-a" ]; then
  shift 2
fi
if [ -z "\${RUNFREE_FAKE_SHA:-}" ]; then
  exec ${REAL_SHA256.map((a) => `"${a}"`).join(" ")} "$@"
fi
for file in "$@"; do
  printf '%s  %s\n' "\${RUNFREE_FAKE_SHA}" "$file"
done
`;
  writeExecutable(path.join(fakeBin, "shasum"), checksumTool);
  writeExecutable(path.join(fakeBin, "sha256sum"), checksumTool);
}

const REAL_SHA256 = fs.existsSync("/usr/bin/sha256sum") ? ["/usr/bin/sha256sum"] : ["/usr/bin/shasum", "-a", "256"];
function sha256(file: string): string {
  return childProcess.execFileSync(REAL_SHA256[0] as string, [...REAL_SHA256.slice(1), file], { encoding: "utf8" }).split(" ")[0] as string;
}

type ArchiveOptions = Readonly<{
  layout?: "legacy" | "bin";
  parts?: boolean;
  /** Changes the staged tree before it is archived. */
  change?: (stage: string) => void;
  /** Member list for tar; default: everything staged. */
  members?: string[];
  tarFlags?: string[];
}>;

/** A real release archive: bin/runfree, LICENSE, NOTICE and, with `parts`, libexec/runfree/0.2.0/. */
function makeArchive(name: string, o: ArchiveOptions = {}): string {
  const stage = path.join(tmp, "stage", name);
  fs.mkdirSync(stage, { recursive: true });
  const binary = o.layout === "legacy" ? "runfree" : "bin/runfree";
  fs.mkdirSync(path.dirname(path.join(stage, binary)), { recursive: true });
  fs.writeFileSync(path.join(stage, binary), '#!/usr/bin/env bash\nprintf "runfree fake\\n"\n', { mode: 0o755 });
  fs.writeFileSync(path.join(stage, "LICENSE"), "MIT\n");
  fs.writeFileSync(path.join(stage, "NOTICE"), "notices\n");
  if (o.parts === true) {
    const parts = path.join(stage, "libexec/runfree/0.2.0");
    fs.mkdirSync(path.join(parts, "virtiofsd/usr/libexec"), { recursive: true });
    fs.writeFileSync(path.join(parts, "vmlinuz"), "kernel");
    fs.writeFileSync(path.join(parts, "rfconfine"), "rfconfine", { mode: 0o755 });
    fs.writeFileSync(path.join(parts, "virtiofsd/usr/libexec/virtiofsd"), "virtiofsd", { mode: 0o755 });
    fs.writeFileSync(
      path.join(parts, "SHA256SUMS"),
      ["rfconfine", "virtiofsd/usr/libexec/virtiofsd", "vmlinuz"].map((n) => `${sha256(path.join(parts, n))}  ${n}\n`).join(""),
    );
  }
  o.change?.(stage);
  const members = o.members ?? [binary, "LICENSE", "NOTICE", ...(o.parts === true ? ["libexec/runfree/0.2.0"] : [])];
  const archive = path.join(tmp, `${name}.tar.gz`);
  childProcess.execFileSync("tar", [...(o.tarFlags ?? []), "-C", stage, "-czf", archive, ...members]);
  return archive;
}

function useArchives(plain: string, vm: string = plain, hash?: string): void {
  fakeArchive = plain;
  fakeVmArchive = vm;
  const line = (target: string) => `${hash ?? sha256(target.includes("linux-x64") ? vm : plain)}  runfree-0.2.0-${target}.tar.gz`;
  fs.writeFileSync(
    fakeManifest,
    [line("darwin-arm64"), line("darwin-x64"), line("linux-arm64"), line("linux-x64"), ""].join("\n"),
  );
}

function runInstall(env: NodeJS.ProcessEnv = {}): childProcess.SpawnSyncReturns<string> {
  return childProcess.spawnSync("bash", ["scripts/install-cutover.sh"], {
    cwd: repoRoot,
    encoding: "utf8",
    env: {
      ...process.env,
      PATH: `${fakeBin}${path.delimiter}${process.env.PATH ?? ""}`,
      RUNFREE_FAKE_LOG: fakeLog,
      RUNFREE_FAKE_MANIFEST: fakeManifest,
      RUNFREE_FAKE_ARCHIVE: fakeArchive,
      RUNFREE_FAKE_VM_ARCHIVE: fakeVmArchive,
      RUNFREE_VERSION: "0.2.0",
      ...env,
    },
  });
}

beforeEach(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-install-test-")));
  fakeBin = path.join(tmp, "bin");
  fakeLog = path.join(tmp, "curl.log");
  fakeManifest = path.join(tmp, "runfree.sha256");
  fs.mkdirSync(fakeBin, { recursive: true });
  installFakeTools();
  useArchives(makeArchive("plain"), makeArchive("vm", { parts: true }));
});

afterEach(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

describe("scripts/install-cutover.sh (the installer the VM cutover ships, D33)", () => {
  test("prints help without downloading release assets", () => {
    const result = childProcess.spawnSync("bash", ["scripts/install-cutover.sh", "--help"], {
      cwd: repoRoot,
      encoding: "utf8",
      env: {
        ...process.env,
        PATH: `${fakeBin}${path.delimiter}${process.env.PATH ?? ""}`,
        RUNFREE_FAKE_LOG: fakeLog,
        RUNFREE_FAKE_MANIFEST: fakeManifest,
      },
    });

    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain("Usage: scripts/install.sh");
    expect(fs.existsSync(fakeLog)).toBe(false);
  });

  test.each([
    ["Darwin", "arm64", "darwin-arm64"],
    ["Linux", "x86_64", "linux-x64"],
    ["Linux", "aarch64", "linux-arm64"],
    ["Linux", "arm64", "linux-arm64"],
  ])("maps %s %s to %s", (osName, archName, target) => {
    const installDir = path.join(tmp, "install", target);
    const result = runInstall({
      RUNFREE_FAKE_UNAME_S: osName,
      RUNFREE_FAKE_UNAME_M: archName,
      RUNFREE_INSTALL_DIR: installDir,
    });

    expect(result.status, result.stderr).toBe(0);
    const log = fs.readFileSync(fakeLog, "utf8");
    expect(log).toContain(`runfree-0.2.0-${target}.tar.gz`);
  });

  test("offers exactly the targets the release builds", () => {
    // The installer is fetched standalone, so it carries its own copy of the
    // platform map. An installer that offers a target the release does not
    // publish sends the user to a download URL that 404s.
    const script = fs.readFileSync(path.join(repoRoot, "scripts/install-cutover.sh"), "utf8");
    // Two uname spellings of Linux arm64 map to one target.
    const offered = [...new Set([...script.matchAll(/^\s*\w+:\S+\)\s*target="([^"]+)"/gm)].map((match) => match[1]))];

    const released = fs
      .readFileSync(path.join(repoRoot, "scripts/release-targets.txt"), "utf8")
      .split("\n")
      .map((line) => line.replace(/#.*$/, "").trim())
      .filter((line) => line.length > 0)
      .map((line) => line.split(/\s+/)[0]);

    expect(offered.length).toBeGreaterThan(0);
    expect(offered.sort()).toEqual(released.sort());
  });

  test("does not install on Intel macOS, which this release does not publish", () => {
    const installDir = path.join(tmp, "install", "darwin-x64");
    const result = runInstall({
      RUNFREE_FAKE_UNAME_S: "Darwin",
      RUNFREE_FAKE_UNAME_M: "x86_64",
      RUNFREE_INSTALL_DIR: installDir,
    });

    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("Intel macOS release binaries are not published");
    expect(result.stderr).toContain("Apple Silicon");
    expect(fs.existsSync(path.join(installDir, "runfree"))).toBe(false);
    expect(fs.existsSync(fakeLog)).toBe(false);
  });

  test("uses an explicit RUNFREE_VERSION without resolving latest", () => {
    const installDir = path.join(tmp, "install", "explicit-version");
    const result = runInstall({ RUNFREE_INSTALL_DIR: installDir });

    expect(result.status, result.stderr).toBe(0);
    const log = fs.readFileSync(fakeLog, "utf8");
    expect(log).toContain("https://github.com/genged/runfree/releases/download/v0.2.0/runfree-0.2.0-darwin-arm64.tar.gz");
    expect(log).not.toContain("api.github.com");
  });

  test("refuses a musl Linux before downloading, because the binaries need glibc", () => {
    const installDir = path.join(tmp, "install", "linux-musl");
    const result = runInstall({
      RUNFREE_FAKE_UNAME_S: "Linux",
      RUNFREE_FAKE_UNAME_M: "x86_64",
      RUNFREE_FAKE_LIBC: "musl",
      RUNFREE_INSTALL_DIR: installDir,
    });

    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("need glibc");
    expect(fs.existsSync(path.join(installDir, "runfree"))).toBe(false);
    expect(fs.existsSync(fakeLog)).toBe(false);
  });

  test("fails checksum mismatch before installing", () => {
    useArchives(fakeArchive, fakeVmArchive, "a".repeat(64));
    const installDir = path.join(tmp, "install", "mismatch");
    const result = runInstall({
      RUNFREE_FAKE_SHA: "b".repeat(64),
      RUNFREE_INSTALL_DIR: installDir,
    });

    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("checksum mismatch");
    expect(fs.existsSync(path.join(installDir, "runfree"))).toBe(false);
  });

  test("creates the install directory and installs the binary with safe permissions", () => {
    const installDir = path.join(tmp, "nested", "bin");
    const result = runInstall({ RUNFREE_INSTALL_DIR: installDir });

    expect(result.status, result.stderr).toBe(0);
    expect(fs.statSync(installDir).mode & 0o777).toBe(0o755);
    expect(fs.statSync(path.join(installDir, "runfree")).mode & 0o777).toBe(0o755);
    expect(result.stdout).toContain(`installed runfree to ${path.join(installDir, "runfree")}`);
  });

  test("warns when the install directory is not on PATH", () => {
    const installDir = path.join(tmp, "not-on-path");
    const result = runInstall({ RUNFREE_INSTALL_DIR: installDir });

    expect(result.status, result.stderr).toBe(0);
    expect(result.stderr).toContain(`warning: ${installDir} is not on PATH`);
  });

  test("installs an older single-binary archive as before", () => {
    useArchives(makeArchive("legacy", { layout: "legacy" }));
    const installDir = path.join(tmp, "legacy", "bin");
    const result = runInstall({ RUNFREE_INSTALL_DIR: installDir });

    expect(result.status, result.stderr).toBe(0);
    expect(fs.readFileSync(path.join(installDir, "runfree"), "utf8")).toContain("runfree fake");
    expect(fs.existsSync(path.join(tmp, "legacy", "libexec"))).toBe(false);
  });

  test("installs linux-x64 VM parts beside the binary's real prefix (VM-AST-4)", () => {
    const realBin = path.join(tmp, "real", "bin");
    fs.mkdirSync(realBin, { recursive: true, mode: 0o755 });
    fs.chmodSync(path.join(tmp, "real"), 0o755);
    // The install folder reached through a link: runfree resolves its own
    // real path, so the parts belong beside the real folder.
    fs.symlinkSync(realBin, path.join(tmp, "linked-bin"));
    const result = runInstall({
      RUNFREE_FAKE_UNAME_S: "Linux",
      RUNFREE_FAKE_UNAME_M: "x86_64",
      RUNFREE_INSTALL_DIR: path.join(tmp, "linked-bin"),
    });

    expect(result.status, result.stderr).toBe(0);
    const parts = path.join(tmp, "real", "libexec/runfree/0.2.0");
    expect(fs.readFileSync(path.join(parts, "vmlinuz"), "utf8")).toBe("kernel");
    expect(fs.readFileSync(path.join(parts, "virtiofsd/usr/libexec/virtiofsd"), "utf8")).toBe("virtiofsd");
    for (const p of [parts, path.dirname(parts), path.join(parts, "virtiofsd"), path.join(parts, "vmlinuz")]) {
      expect(fs.statSync(p).mode & 0o022).toBe(0);
    }
    expect(fs.statSync(path.join(parts, "rfconfine")).mode & 0o111).not.toBe(0);
    expect(fs.existsSync(path.join(realBin, "runfree"))).toBe(true);
    expect(fs.readdirSync(path.dirname(parts))).toEqual(["0.2.0"]);
  });

  test("reinstalling the same version replaces a damaged parts folder whole (the reclaim)", () => {
    const installDir = path.join(tmp, "again", "bin");
    const env = { RUNFREE_FAKE_UNAME_S: "Linux", RUNFREE_FAKE_UNAME_M: "x86_64", RUNFREE_INSTALL_DIR: installDir };
    expect(runInstall(env).status).toBe(0);
    const parts = path.join(tmp, "again", "libexec/runfree/0.2.0");
    fs.writeFileSync(path.join(parts, "vmlinuz"), "tampered");
    fs.writeFileSync(path.join(parts, "virtiofsd/libevil.so"), "x");

    const result = runInstall(env);

    expect(result.status, result.stderr).toBe(0);
    expect(fs.readFileSync(path.join(parts, "vmlinuz"), "utf8")).toBe("kernel");
    expect(fs.existsSync(path.join(parts, "virtiofsd/libevil.so"))).toBe(false);
    expect(fs.readdirSync(path.dirname(parts))).toEqual(["0.2.0"]);
  });

  const refusedArchives: Array<[string, () => string, RegExp]> = [
    ["a linux-x64 archive without its VM parts", () => makeArchive("partial"), /no VM parts folder libexec\/runfree\/0.2.0; refusing a partial install/],
    ["a changed part", () => makeArchive("changed", { parts: true, change: (d) => fs.writeFileSync(path.join(d, "libexec/runfree/0.2.0/vmlinuz"), "evil") }), /VM part does not match SHA256SUMS: vmlinuz/],
    ["an unlisted part", () => makeArchive("unlisted", { parts: true, change: (d) => fs.writeFileSync(path.join(d, "libexec/runfree/0.2.0/libevil.so"), "x") }), /does not match its SHA256SUMS/],
    ["a missing part", () => makeArchive("missing", { parts: true, change: (d) => fs.rmSync(path.join(d, "libexec/runfree/0.2.0/rfconfine")) }), /listed in SHA256SUMS is missing: rfconfine/],
    ["a listing that names a file outside the folder", () => makeArchive("escape", {
      parts: true,
      change: (d) => fs.appendFileSync(path.join(d, "libexec/runfree/0.2.0/SHA256SUMS"), `${"a".repeat(64)}  ../../../bin/runfree\n`),
    }), /malformed SHA256SUMS line/],
    ["parts for another version", () => makeArchive("other-version", {
      parts: true,
      change: (d) => fs.renameSync(path.join(d, "libexec/runfree/0.2.0"), path.join(d, "libexec/runfree/0.1.0")),
      members: ["bin/runfree", "LICENSE", "NOTICE", "libexec/runfree/0.1.0"],
    }), /unexpected archive member: libexec\/runfree\/0.1.0/],
    ["a link member", () => makeArchive("link", {
      parts: true,
      change: (d) => fs.symlinkSync("/etc/passwd", path.join(d, "libexec/runfree/0.2.0/passwd")),
    }), /link/],
    ["an unexpected member", () => makeArchive("unexpected", {
      parts: true,
      change: (d) => fs.writeFileSync(path.join(d, "install.sh"), "x"),
      members: ["bin/runfree", "LICENSE", "NOTICE", "libexec/runfree/0.2.0", "install.sh"],
    }), /unexpected archive member: install.sh/],
    ["a member that climbs out", () => makeArchive("climb", {
      parts: true,
      change: (d) => fs.writeFileSync(path.join(d, "..", "evil"), "x"),
      members: ["bin/runfree", "LICENSE", "NOTICE", "libexec/runfree/0.2.0", "../evil"],
      tarFlags: ["-P"],
    }), /escapes the install folder: \.\.\/evil/],
    ["both binary layouts", () => makeArchive("both", {
      parts: true,
      change: (d) => fs.copyFileSync(path.join(d, "bin/runfree"), path.join(d, "runfree")),
      members: ["bin/runfree", "runfree", "LICENSE", "NOTICE", "libexec/runfree/0.2.0"],
    }), /both runfree and bin\/runfree/],
  ];

  test.each(refusedArchives)("refuses %s before writing anything", (_label, build, message) => {
    useArchives(fakeArchive, build());
    const prefix = path.join(tmp, "refused");
    const result = runInstall({
      RUNFREE_FAKE_UNAME_S: "Linux",
      RUNFREE_FAKE_UNAME_M: "x86_64",
      RUNFREE_INSTALL_DIR: path.join(prefix, "bin"),
    });

    expect(result.status).not.toBe(0);
    expect(result.stderr).toMatch(message);
    expect(fs.existsSync(prefix)).toBe(false);
    expect(fs.existsSync(path.join(tmp, "evil"))).toBe(false);
  });

  test("refuses a world-writable install prefix, which runfree would refuse, before installing", () => {
    const prefix = path.join(tmp, "shared");
    fs.mkdirSync(path.join(prefix, "libexec"), { recursive: true });
    fs.chmodSync(prefix, 0o755);
    fs.chmodSync(path.join(prefix, "libexec"), 0o777);
    const result = runInstall({
      RUNFREE_FAKE_UNAME_S: "Linux",
      RUNFREE_FAKE_UNAME_M: "x86_64",
      RUNFREE_INSTALL_DIR: path.join(prefix, "bin"),
    });

    expect(result.status).not.toBe(0);
    expect(result.stderr).toMatch(/libexec is world-writable/);
    expect(fs.existsSync(path.join(prefix, "libexec/runfree"))).toBe(false);
    expect(fs.existsSync(path.join(prefix, "bin/runfree"))).toBe(false);
  });

  // VM-AST-4: group-writable folders owned by the user are accepted (user, 2026-11-23).
  test("installs into a group-writable prefix owned by the user", () => {
    const prefix = path.join(tmp, "group");
    fs.mkdirSync(path.join(prefix, "libexec"), { recursive: true });
    fs.chmodSync(prefix, 0o775);
    fs.chmodSync(path.join(prefix, "libexec"), 0o775);
    const result = runInstall({
      RUNFREE_FAKE_UNAME_S: "Linux",
      RUNFREE_FAKE_UNAME_M: "x86_64",
      RUNFREE_INSTALL_DIR: path.join(prefix, "bin"),
    });

    expect(result.status, result.stderr).toBe(0);
    expect(fs.existsSync(path.join(prefix, "libexec/runfree/0.2.0/vmlinuz"))).toBe(true);
    expect(fs.existsSync(path.join(prefix, "bin/runfree"))).toBe(true);
  });

  test("refuses a release version that is not a plain version before downloading", () => {
    const result = runInstall({ RUNFREE_VERSION: "0.2.0/../../x", RUNFREE_INSTALL_DIR: path.join(tmp, "v", "bin") });
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("invalid release version");
    expect(fs.existsSync(fakeLog)).toBe(false);
  });
});
