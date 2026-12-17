import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, test } from "vitest";

const repoRoot = path.resolve(new URL("..", import.meta.url).pathname);

// Read from the helper rather than restated here: a test that repeated the
// literal would keep passing after the helper's value drifted.
const expectedIdentifier = childProcess
  .execFileSync(path.join(repoRoot, "scripts", "macos-code-signing.sh"), ["identifier"], { encoding: "utf8" })
  .trim();

// The fake PATH Bun reports the declared version, so `./bunw` takes its fast
// path and runs it.
const declaredBunVersion = fs.readFileSync(path.join(repoRoot, ".bun-version"), "utf8").trim();

// The host's own SHA-256 tool, for fakes that must hash for real.
const realSha256Tool = fs.existsSync("/usr/bin/sha256sum") ? ["/usr/bin/sha256sum"] : ["/usr/bin/shasum", "-a", "256"];

let tmp: string;
let fakeBin: string;
let artifactDir: string;
let fakeLog: string;

function writeExecutable(filePath: string, content: string): void {
  fs.writeFileSync(filePath, content);
  fs.chmodSync(filePath, 0o755);
}

function installFakeBuildTools(): void {
  writeExecutable(path.join(fakeBin, "node"), `#!/usr/bin/env bash
printf '0.1.0'
`);

  writeExecutable(path.join(fakeBin, "bun"), `#!/usr/bin/env bash
set -euo pipefail
if [ "\${1:-}" = "--version" ]; then
  printf '%s\\n' "\${RUNFREE_FAKE_BUN_VERSION:-${declaredBunVersion}}"
  exit 0
fi
printf '%s\\n' "$*" >> "$RUNFREE_FAKE_LOG"
if [ "\${1:-}" = "build" ]; then
  outfile=""
  while [ "$#" -gt 0 ]; do
    if [ "\${1:-}" = "--outfile" ]; then
      outfile="\${2:-}"
      break
    fi
    shift
  done
  if [ -z "$outfile" ]; then
    printf 'missing fake outfile\\n' >&2
    exit 1
  fi
  mkdir -p "$(dirname "$outfile")"
  printf '#!/usr/bin/env bash\\ncase "\${1:-}" in help) exit 0 ;; *) exit 0 ;; esac\\n' > "$outfile"
  chmod +x "$outfile"
fi
`);

  writeExecutable(path.join(fakeBin, "tar"), `#!/usr/bin/env bash
set -euo pipefail
printf 'tar %s\\n' "$*" >> "$RUNFREE_FAKE_LOG"
archive=""
extract_dir=""
mode="create"
members=()
while [ "$#" -gt 0 ]; do
  if [ "\${1:-}" = "-czf" ] || [ "\${1:-}" = "-cf" ]; then
    archive="\${2:-}"
    mode="create"
    shift 2
    members=("$@")
    break
  fi
  if [ "\${1:-}" = "-xzf" ]; then
    archive="\${2:-}"
    mode="extract"
    shift 2
    continue
  fi
  if [ "\${1:-}" = "-C" ]; then
    extract_dir="\${2:-}"
    shift 2
    continue
  fi
  shift
done
if [ -z "$archive" ]; then
  printf 'missing fake archive path\\n' >&2
  exit 1
fi
if [ "$mode" = "extract" ]; then
  # The binary sits where the cutover switch (spec D33) puts it.
  binary="$extract_dir/runfree"
  if [ "\${RUNFREE_VM_RELEASE_LAYOUT:-0}" = "1" ]; then binary="$extract_dir/bin/runfree"; fi
  mkdir -p "$(dirname "$binary")"
  printf '#!/usr/bin/env bash\\ncase "\${1:-}" in help) exit 0 ;; *) exit 0 ;; esac\\n' > "$binary"
  chmod +x "$binary"
  exit 0
fi
# Real tar refuses to archive a member it cannot stat. A fake that wrote the
# archive regardless would report success for a build that produced no binary.
for member in \${members[@]+"\${members[@]}"}; do
  if [ ! -e "\${extract_dir:-.}/\$member" ]; then
    printf 'tar: %s: Cannot stat: No such file or directory\\n' "\$member" >&2
    exit 1
  fi
done
if [ "$archive" = "-" ]; then
  printf 'fake archive\\n'
  exit 0
fi
mkdir -p "$(dirname "$archive")"
printf 'fake archive\\n' > "$archive"
`);

  // RUNFREE_FAKE_REAL_SHA=1: hash for real, for the VM parts checks.
  writeExecutable(path.join(fakeBin, "shasum"), `#!/usr/bin/env bash
set -euo pipefail
if [ "\${1:-}" = "-a" ]; then
  shift 2
fi
if [ "\${RUNFREE_FAKE_REAL_SHA:-}" = "1" ]; then
  exec ${realSha256Tool.map((a) => `"${a}"`).join(" ")} "$@"
fi
for file in "$@"; do
  printf 'fakehash  %s\\n' "$file"
done
`);
}

function installFakeMacSigningTools(): void {
  writeExecutable(path.join(fakeBin, "codesign"), `#!/usr/bin/env bash
printf 'codesign %s\\n' "$*" >> "$RUNFREE_FAKE_LOG"
if [ "\${1:-}" = "--display" ]; then
  # Real codesign writes its display output to stderr, and the identifier it
  # reports is what the packaging assertion reads.
  printf 'Identifier=%s\\n' "\${RUNFREE_FAKE_CODESIGN_IDENTIFIER:-dev.runfree.cli}" >&2
fi
`);

  // Both exist on any macOS host, so a test that only checked "the script did
  // not call spctl" would prove nothing about what the script is capable of
  // reaching. These log every invocation, which makes their absence from the
  // log evidence rather than an assumption.
  writeExecutable(path.join(fakeBin, "spctl"), `#!/usr/bin/env bash
printf 'spctl %s\\n' "$*" >> "$RUNFREE_FAKE_LOG"
`);

  writeExecutable(path.join(fakeBin, "xcrun"), `#!/usr/bin/env bash
printf 'xcrun %s\\n' "$*" >> "$RUNFREE_FAKE_LOG"
`);
}

function runScript(
  scriptPath: string,
  args: string[] = [],
  env: NodeJS.ProcessEnv = {},
  cwd: string = repoRoot,
): childProcess.SpawnSyncReturns<string> {
  return childProcess.spawnSync("bash", [path.resolve(repoRoot, scriptPath), ...args], {
    cwd,
    encoding: "utf8",
    env: {
      ...process.env,
      PATH: `${fakeBin}${path.delimiter}${process.env.PATH ?? ""}`,
      RUNFREE_ARTIFACT_DIR: artifactDir,
      RUNFREE_FAKE_LOG: fakeLog,
      ...env,
    },
  });
}

beforeEach(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-release-scripts-")));
  fakeBin = path.join(tmp, "bin");
  artifactDir = path.join(tmp, "artifacts");
  fakeLog = path.join(tmp, "fake-tools.log");
  fs.mkdirSync(fakeBin, { recursive: true });
  fs.mkdirSync(artifactDir, { recursive: true });
  installFakeBuildTools();
});

afterEach(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

describe("release packaging scripts", () => {
  test("install:bin refreshes workspace dependencies before building", () => {
    const packageJson = JSON.parse(fs.readFileSync(path.join(repoRoot, "package.json"), "utf8")) as {
      scripts?: Record<string, string>;
    };
    const installBin = packageJson.scripts?.["install:bin"] ?? "";

    expect(installBin).toContain("pnpm install --frozen-lockfile");
    expect(installBin.indexOf("pnpm install --frozen-lockfile")).toBeLessThan(installBin.indexOf("pnpm run build:bin"));
  });

  test("package script accepts explicit target arguments and skips checksums for CI fan-out", () => {
    const result = runScript("scripts/package-homebrew-artifacts.sh", ["darwin-arm64"], {
      RUNFREE_SKIP_CHECKSUM: "1",
    });

    expect(result.status, result.stderr).toBe(0);
    expect(fs.existsSync(path.join(artifactDir, "runfree-0.1.0-darwin-arm64.tar.gz"))).toBe(true);
    expect(fs.existsSync(path.join(artifactDir, "runfree-0.1.0.sha256"))).toBe(false);

    const log = fs.readFileSync(fakeLog, "utf8");
    expect(log).toContain("--target bun-darwin-arm64");
  });

  // VM runtime spec VM-SEL-1: a release build turns the developer switches
  // off, so RUNFREE_BACKEND refuses (scripts/release-dev-switches.test.ts runs
  // a binary built with this flag).
  test("package script builds every target with the developer switches off", () => {
    const result = runScript("scripts/package-homebrew-artifacts.sh", ["darwin-arm64", "linux-x64"], {
      RUNFREE_SKIP_CHECKSUM: "1",
    });

    expect(result.status, result.stderr).toBe(0);
    const builds = fs.readFileSync(fakeLog, "utf8").split("\n").filter((line) => line.startsWith("build ") && line.includes("--compile"));
    expect(builds).toHaveLength(2);
    for (const line of builds) expect(line).toContain("--define RUNFREE_DEV_SWITCHES=false");
  });

  // The release workflow passes RUNFREE_ARTIFACT_DIR as a workspace-relative
  // path. The bun compile runs from a scratch working directory, so an
  // unresolved relative outfile wrote the binary there and left the build
  // directory empty until tar failed on the missing member.
  test("package script writes the binary under a relative RUNFREE_ARTIFACT_DIR", () => {
    const result = runScript(
      "scripts/package-homebrew-artifacts.sh",
      ["darwin-arm64"],
      { RUNFREE_ARTIFACT_DIR: path.basename(artifactDir), RUNFREE_SKIP_CHECKSUM: "1" },
      tmp,
    );

    expect(result.status, result.stderr).toBe(0);
    expect(fs.existsSync(path.join(artifactDir, "build", "darwin-arm64", "runfree"))).toBe(true);
    expect(fs.existsSync(path.join(artifactDir, "runfree-0.1.0-darwin-arm64.tar.gz"))).toBe(true);
  });

  test("package script accepts RUNFREE_ARTIFACT_TARGETS", () => {
    const result = runScript("scripts/package-homebrew-artifacts.sh", [], {
      RUNFREE_ARTIFACT_TARGETS: "darwin-arm64",
      RUNFREE_SKIP_CHECKSUM: "1",
    });

    expect(result.status, result.stderr).toBe(0);
    expect(fs.existsSync(path.join(artifactDir, "runfree-0.1.0-darwin-arm64.tar.gz"))).toBe(true);
    expect(fs.existsSync(path.join(artifactDir, "runfree-0.1.0-linux-x64.tar.gz"))).toBe(false);
  });

  test.each(["linux-riscv64", "darwin-x64"])(
    "package script rejects %s, which this release does not build, before building anything",
    (unknownTarget) => {
      const result = runScript("scripts/package-homebrew-artifacts.sh", ["darwin-arm64", unknownTarget], {
        RUNFREE_SKIP_CHECKSUM: "1",
      });

      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain(`unknown release target: ${unknownTarget}`);
      expect(fs.existsSync(fakeLog)).toBe(false);
    },
  );

  test("package script puts the license and third-party notices in the archive", () => {
    const result = runScript("scripts/package-homebrew-artifacts.sh", ["darwin-arm64"], {
      RUNFREE_SKIP_CHECKSUM: "1",
    });

    expect(result.status, result.stderr).toBe(0);
    const buildDir = path.join(artifactDir, "build/darwin-arm64");
    expect(fs.existsSync(path.join(buildDir, "LICENSE"))).toBe(true);
    expect(fs.existsSync(path.join(buildDir, "NOTICE"))).toBe(true);
    const log = fs.readFileSync(fakeLog, "utf8");
    expect(log).toMatch(/-czf .*runfree-0\.1\.0-darwin-arm64\.tar\.gz runfree LICENSE NOTICE/);
  });

  test("package script refuses a PATH Bun other than the declared one when bunw cannot download", () => {
    const emptyCache = path.join(tmp, "bun-cache");
    const result = runScript("scripts/package-homebrew-artifacts.sh", ["darwin-arm64"], {
      RUNFREE_FAKE_BUN_VERSION: "1.3.15",
      RUNFREE_BUN_CACHE: emptyCache,
      // Nothing listens on port 9 here, so the download fails at once.
      RUNFREE_BUN_REGISTRY: "http://127.0.0.1:9",
      RUNFREE_SKIP_CHECKSUM: "1",
    });

    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("bunw: no Bun was run.");
    expect(fs.existsSync(fakeLog) ? fs.readFileSync(fakeLog, "utf8") : "").not.toMatch(/^build /m);
    expect(fs.existsSync(path.join(artifactDir, "runfree-0.1.0-darwin-arm64.tar.gz"))).toBe(false);
  });

  test("checksum script hashes only the advertised release tarballs", () => {
    for (const target of ["darwin-arm64", "linux-arm64", "linux-x64"]) {
      fs.writeFileSync(path.join(artifactDir, `runfree-0.1.0-${target}.tar.gz`), target);
    }
    fs.writeFileSync(path.join(artifactDir, "runfree-0.1.0-darwin-x64.tar.gz"), "stale-intel");
    fs.writeFileSync(path.join(artifactDir, "runfree-0.1.0-linux-riscv64.tar.gz"), "stale-riscv");
    fs.mkdirSync(path.join(artifactDir, "notary"), { recursive: true });
    fs.writeFileSync(path.join(artifactDir, "notary/runfree-0.1.0-darwin-arm64.zip"), "notary");

    const result = runScript("scripts/checksum-release-artifacts.sh", ["0.1.0"]);

    expect(result.status, result.stderr).toBe(0);
    const checksum = fs.readFileSync(path.join(artifactDir, "runfree-0.1.0.sha256"), "utf8");
    expect(checksum).toContain("runfree-0.1.0-darwin-arm64.tar.gz");
    expect(checksum).toContain("runfree-0.1.0-linux-arm64.tar.gz");
    expect(checksum).toContain("runfree-0.1.0-linux-x64.tar.gz");
    expect(checksum).not.toContain("darwin-x64");
    expect(checksum).not.toContain("riscv64");
    expect(checksum).not.toContain(".zip");
  });

  test("checksum script refuses a manifest when an advertised target is missing", () => {
    const result = runScript("scripts/checksum-release-artifacts.sh", ["0.1.0"]);

    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("missing release tarball");
    expect(fs.existsSync(path.join(artifactDir, "runfree-0.1.0.sha256"))).toBe(false);
  });

  test("checksum script records a per-target hash for one signed candidate", () => {
    fs.writeFileSync(path.join(artifactDir, "runfree-0.1.0-darwin-arm64.tar.gz"), "darwin-arm64");

    const result = runScript("scripts/checksum-release-artifacts.sh", ["0.1.0", "darwin-arm64"]);

    expect(result.status, result.stderr).toBe(0);
    const recorded = fs.readFileSync(path.join(artifactDir, "runfree-0.1.0-darwin-arm64.tar.gz.sha256"), "utf8");
    expect(recorded).toContain("runfree-0.1.0-darwin-arm64.tar.gz");
    // Per-target mode writes only the candidate record, never the manifest the
    // installer verifies against.
    expect(fs.existsSync(path.join(artifactDir, "runfree-0.1.0.sha256"))).toBe(false);
  });

  test("checksum script stops publication when an archive no longer matches its build-job hash", () => {
    for (const target of ["darwin-arm64", "linux-arm64", "linux-x64"]) {
      fs.writeFileSync(path.join(artifactDir, `runfree-0.1.0-${target}.tar.gz`), target);
    }
    fs.writeFileSync(
      path.join(artifactDir, "runfree-0.1.0-darwin-arm64.tar.gz.sha256"),
      "adifferenthash  runfree-0.1.0-darwin-arm64.tar.gz\n",
    );

    const result = runScript("scripts/checksum-release-artifacts.sh", ["0.1.0"]);

    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("candidate checksum mismatch");
    expect(result.stderr).toContain("Nothing was published");
    expect(fs.existsSync(path.join(artifactDir, "runfree-0.1.0.sha256"))).toBe(false);
  });

  test("ad-hoc signing script signs, repacks, and checks the bytes that ship, without claiming an assessment", () => {
    installFakeMacSigningTools();
    const buildDir = path.join(artifactDir, "build/darwin-arm64");
    fs.mkdirSync(buildDir, { recursive: true });
    const binary = path.join(buildDir, "runfree");
    fs.writeFileSync(binary, "#!/usr/bin/env bash\ncase \"${1:-}\" in help) exit 0 ;; *) exit 0 ;; esac\n");
    fs.chmodSync(binary, 0o755);

    const result = runScript("scripts/sign-adhoc-macos-target.sh", ["darwin-arm64"], {
      RUNFREE_RELEASE_VERSION: "0.1.0",
    });

    expect(result.status, result.stderr).toBe(0);
    expect(fs.existsSync(path.join(artifactDir, "runfree-0.1.0-darwin-arm64.tar.gz"))).toBe(true);
    const log = fs.readFileSync(fakeLog, "utf8");
    expect(log).toContain(`--identifier ${expectedIdentifier}`);
    expect(log).toContain("--sign -");
    // An ad-hoc binary cannot pass Gatekeeper assessment and carries no ticket.
    // Running either tool here would fail every release, or worse, appear to
    // prove something it does not.
    expect(log).not.toContain("spctl");
    expect(log).not.toContain("xcrun");
    // The repacked archive has to match the shape the unsigned packaging path
    // produced, and the identifier is checked again on what comes back out.
    expect(log).toMatch(/tar -C .*build\/darwin-arm64 -czf .*runfree-0\.1\.0-darwin-arm64\.tar\.gz runfree LICENSE NOTICE/);
    const displays = log.split("\n").filter((line) => line.startsWith("codesign --display"));
    expect(displays).toHaveLength(2);
    expect(displays[1]).toContain("final-artifact/runfree");
    // With no notarization ticket, the checksum is the release's only
    // integrity evidence, so it has to exist.
    expect(fs.existsSync(path.join(artifactDir, "runfree-0.1.0-darwin-arm64.tar.gz.sha256"))).toBe(true);
  });

  test("ad-hoc signing script stops a candidate whose shipped bytes lost the identifier", () => {
    installFakeMacSigningTools();
    const buildDir = path.join(artifactDir, "build/darwin-arm64");
    fs.mkdirSync(buildDir, { recursive: true });
    const binary = path.join(buildDir, "runfree");
    fs.writeFileSync(binary, "#!/usr/bin/env bash\nexit 0\n");
    fs.chmodSync(binary, 0o755);

    const result = runScript("scripts/sign-adhoc-macos-target.sh", ["darwin-arm64"], {
      RUNFREE_RELEASE_VERSION: "0.1.0",
      RUNFREE_FAKE_CODESIGN_IDENTIFIER: "a.out",
    });

    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("generic linker identifier a.out");
    expect(fs.existsSync(path.join(artifactDir, "runfree-0.1.0-darwin-arm64.tar.gz.sha256"))).toBe(false);
  });

  test("ad-hoc signing script refuses a target this release does not build", () => {
    installFakeMacSigningTools();

    const result = runScript("scripts/sign-adhoc-macos-target.sh", ["darwin-x64"]);

    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("usage:");
    expect(result.stderr).toContain("darwin-arm64");
  });

  test("ad-hoc signing script refuses a Linux target before touching codesign", () => {
    installFakeMacSigningTools();

    const result = runScript("scripts/sign-adhoc-macos-target.sh", ["linux-x64"], {
      RUNFREE_RELEASE_VERSION: "0.1.0",
    });

    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("not a macOS release target: linux-x64");
    expect(fs.existsSync(fakeLog)).toBe(false);
  });

  test("ad-hoc signing script refuses to sign a candidate that was never built", () => {
    installFakeMacSigningTools();

    const result = runScript("scripts/sign-adhoc-macos-target.sh", ["darwin-arm64"], {
      RUNFREE_RELEASE_VERSION: "0.1.0",
    });

    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("missing release binary");
    expect(fs.existsSync(fakeLog)).toBe(false);
  });

});

describe("macOS code-signing identifier", () => {
  function runIdentityScript(args: string[], env: NodeJS.ProcessEnv = {}): childProcess.SpawnSyncReturns<string> {
    return runScript("scripts/macos-code-signing.sh", args, env);
  }

  test("names one Runfree-specific identifier instead of the linker default", () => {
    const result = runIdentityScript(["identifier"]);

    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout.trim()).toBe(expectedIdentifier);
    expect(expectedIdentifier).not.toBe("a.out");
    // Reverse-DNS, tool-scoped, and without a version: the identifier names
    // the program across every release, because macOS keys the user's
    // protected-folder and Gatekeeper decisions off it.
    expect(expectedIdentifier).toMatch(/^[a-z][a-z0-9-]*(\.[a-z0-9-]+)+$/);
    expect(expectedIdentifier).not.toMatch(/\d+\.\d+\.\d+/);
  });

  test("the identifier lives in one place, so local and release binaries cannot drift apart", () => {
    const tracked = childProcess
      .execFileSync("git", ["ls-files", "scripts", ".github", "docs"], { cwd: repoRoot, encoding: "utf8" })
      .split("\n")
      .filter((file) => file.length > 0 && !file.endsWith(".test.ts"));

    const hardcoded = tracked.filter((file) => {
      if (file === "scripts/macos-code-signing.sh") return false;
      const contents = fs.readFileSync(path.join(repoRoot, file), "utf8");
      // Documentation may name the identifier; source that signs or checks it
      // may not.
      return contents.includes(expectedIdentifier) && !file.startsWith("docs/");
    });

    expect(hardcoded).toEqual([]);
  });

  test("accepts a binary that reports the expected identifier", () => {
    installFakeMacSigningTools();
    const binary = path.join(tmp, "runfree");
    fs.writeFileSync(binary, "binary");

    const result = runIdentityScript(["assert", binary]);

    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain(`code-signing identifier verified for ${binary}: ${expectedIdentifier}`);
  });

  test("refuses a binary signed under someone else's identifier", () => {
    installFakeMacSigningTools();
    const binary = path.join(tmp, "runfree");
    fs.writeFileSync(binary, "binary");

    const result = runIdentityScript(["assert", binary], { RUNFREE_FAKE_CODESIGN_IDENTIFIER: "com.example.other" });

    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain(`reports code-signing identifier com.example.other, expected ${expectedIdentifier}`);
  });

  test("local signing applies the identifier and the entitlements the release path uses", () => {
    installFakeMacSigningTools();
    const binary = path.join(tmp, "runfree");
    fs.writeFileSync(binary, "binary");

    const result = runIdentityScript(["sign-local", binary]);

    expect(result.status, result.stderr).toBe(0);
    const log = fs.readFileSync(fakeLog, "utf8");
    expect(log).toContain(`--identifier ${expectedIdentifier}`);
    expect(log).toContain("scripts/macos-entitlements.plist");
    // Ad-hoc: a local build is not notarized, and pretending otherwise would
    // produce a signature that fails assessment rather than a usable binary.
    expect(log).toContain("--sign -");
  });

  test("refuses a binary path that does not exist rather than reporting success", () => {
    installFakeMacSigningTools();

    const result = runIdentityScript(["assert", path.join(tmp, "absent")]);

    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("missing binary");
  });
});

// The cutover switch (spec D33) on: the layout the VM cutover release ships
// (bin/runfree, and VM parts on linux-x64). The tests above run with it off,
// today's layout, unchanged.
const ON = { RUNFREE_VM_RELEASE_LAYOUT: "1" };
/** The proxy build label packaging compiles in beside the manifest (OLD-2). */
const PROXY_BUILD = `sha256:${"c".repeat(64)}`;

describe("release packaging scripts with the cutover layout on (D33)", () => {
  test("package script writes bin/runfree and archives it first", () => {
    const result = runScript("scripts/package-homebrew-artifacts.sh", ["darwin-arm64"], { ...ON, RUNFREE_SKIP_CHECKSUM: "1" });

    expect(result.status, result.stderr).toBe(0);
    expect(fs.existsSync(path.join(artifactDir, "build", "darwin-arm64", "bin/runfree"))).toBe(true);
    expect(fs.existsSync(path.join(artifactDir, "build", "darwin-arm64", "runfree"))).toBe(false);
    expect(fs.readFileSync(fakeLog, "utf8")).toMatch(/-czf .*runfree-0\.1\.0-darwin-arm64\.tar\.gz bin\/runfree LICENSE NOTICE$/m);
  });

  // VM parts (D22): only linux-x64 carries them, from the folder `make
  // vm-parts` built, checked against its SHA256SUMS before anything builds.
  function vmPartsFolder(): string {
    const dir = path.join(tmp, "vm-parts/libexec/runfree/0.1.0");
    fs.mkdirSync(path.join(dir, "virtiofsd/usr/libexec"), { recursive: true });
    fs.writeFileSync(path.join(dir, "vmlinuz"), "kernel");
    fs.writeFileSync(path.join(dir, "virtiofsd/usr/libexec/virtiofsd"), "virtiofsd");
    const hash = (name: string) =>
      childProcess.execFileSync(realSha256Tool[0] as string, [...realSha256Tool.slice(1), path.join(dir, name)], { encoding: "utf8" }).split(" ")[0];
    fs.writeFileSync(
      path.join(dir, "SHA256SUMS"),
      ["virtiofsd/usr/libexec/virtiofsd", "vmlinuz"].map((n) => `${hash(n)}  ${n}\n`).join(""),
    );
    return dir;
  }

  test("package script stages the checked VM parts into the linux-x64 archive only", () => {
    const parts = vmPartsFolder();
    const result = runScript("scripts/package-homebrew-artifacts.sh", ["linux-x64", "darwin-arm64"], {
      ...ON,
      RUNFREE_SKIP_CHECKSUM: "1",
      RUNFREE_FAKE_REAL_SHA: "1",
      RUNFREE_VM_PARTS_DIR: parts,
      RUNFREE_VM_PROXY_BUILD: PROXY_BUILD,
    });

    expect(result.status, result.stderr).toBe(0);
    const staged = path.join(artifactDir, "build/linux-x64/libexec/runfree/0.1.0");
    expect(fs.readFileSync(path.join(staged, "vmlinuz"), "utf8")).toBe("kernel");
    expect(fs.readFileSync(path.join(staged, "SHA256SUMS"), "utf8")).toBe(fs.readFileSync(path.join(parts, "SHA256SUMS"), "utf8"));
    expect(fs.statSync(staged).mode & 0o022).toBe(0);
    expect(fs.existsSync(path.join(artifactDir, "build/darwin-arm64/libexec"))).toBe(false);
    const log = fs.readFileSync(fakeLog, "utf8");
    // Review F7: the VM target's archive is deterministic (GNU tar flags, `gzip -n`).
    expect(log).toMatch(/--sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner .*--pax-option=exthdr\.name=%d\/PaxHeaders\/%f,delete=atime,delete=ctime -cf - bin\/runfree LICENSE NOTICE libexec\/runfree\/0\.1\.0$/m);
    expect(fs.existsSync(path.join(artifactDir, "runfree-0.1.0-linux-x64.tar.gz"))).toBe(true);
    expect(log).toMatch(/-czf .*runfree-0\.1\.0-darwin-arm64\.tar\.gz bin\/runfree LICENSE NOTICE$/m);
  });

  test.each([
    ["no parts folder", () => ({}), /linux-x64 ships VM parts: set RUNFREE_VM_PARTS_DIR/],
    ["no proxy build label", () => ({ RUNFREE_VM_PARTS_DIR: vmPartsFolder(), RUNFREE_VM_PROXY_BUILD: "" }), /linux-x64 ships VM parts: set RUNFREE_VM_PROXY_BUILD/],
    ["a malformed proxy build label", () => ({ RUNFREE_VM_PARTS_DIR: vmPartsFolder(), RUNFREE_VM_PROXY_BUILD: `${PROXY_BUILD}\nx` }), /set RUNFREE_VM_PROXY_BUILD/],
    ["a changed part", () => {
      const parts = vmPartsFolder();
      fs.writeFileSync(path.join(parts, "vmlinuz"), "kernel!");
      return { RUNFREE_VM_PARTS_DIR: parts };
    }, /VM part does not match SHA256SUMS: vmlinuz/],
    ["an unlisted part", () => {
      const parts = vmPartsFolder();
      fs.writeFileSync(path.join(parts, "extra.so"), "x");
      return { RUNFREE_VM_PARTS_DIR: parts };
    }, /unlisted or duplicated/],
    ["a missing part", () => {
      const parts = vmPartsFolder();
      fs.rmSync(path.join(parts, "vmlinuz"));
      return { RUNFREE_VM_PARTS_DIR: parts };
    }, /listed in SHA256SUMS is missing: vmlinuz/],
    ["a link among the parts", () => {
      const parts = vmPartsFolder();
      fs.symlinkSync("/etc/passwd", path.join(parts, "passwd"));
      return { RUNFREE_VM_PARTS_DIR: parts };
    }, /link or special file/],
    ["a listing that leaves the folder", () => {
      const parts = vmPartsFolder();
      fs.appendFileSync(path.join(parts, "SHA256SUMS"), `${"a".repeat(64)}  ../../../bin/runfree\n`);
      return { RUNFREE_VM_PARTS_DIR: parts };
    }, /malformed SHA256SUMS line/],
  ])("package script refuses linux-x64 with %s before building anything", (_label, env, message) => {
    const result = runScript("scripts/package-homebrew-artifacts.sh", ["linux-x64"], {
      ...ON,
      RUNFREE_SKIP_CHECKSUM: "1",
      RUNFREE_FAKE_REAL_SHA: "1",
      RUNFREE_VM_PARTS_DIR: "",
      ...env(),
    });

    expect(result.status).not.toBe(0);
    expect(result.stderr).toMatch(message);
    expect(fs.existsSync(fakeLog) ? fs.readFileSync(fakeLog, "utf8") : "").not.toMatch(/^build /m);
    expect(fs.existsSync(path.join(artifactDir, "runfree-0.1.0-linux-x64.tar.gz"))).toBe(false);
  });

  test("package script compiles each target's own parts manifest in, then puts the module back", () => {
    const module = path.join(repoRoot, "packages/cli/src/vm/parts-manifest.generated.ts");
    const before = fs.readFileSync(module, "utf8");
    // A pnpm that records the generator calls and, like the real generator,
    // rewrites the module, and a bun that records which module it compiled.
    writeExecutable(path.join(fakeBin, "pnpm"), `#!/usr/bin/env bash
case "$*" in
  *vm-parts-manifest.ts*) printf 'pnpm %s\\n' "$*" >> "$RUNFREE_FAKE_LOG"; printf '// fake %s\\n' "$*" > "${module}" ;;
esac
`);
    const bun = fs.readFileSync(path.join(fakeBin, "bun"), "utf8");
    writeExecutable(path.join(fakeBin, "bun"), bun.replace('if [ "\${1:-}" = "build" ]; then', `if [ "\${1:-}" = "build" ]; then\n  printf 'compiled with %s\\n' "$(cat "${module}")" >> "$RUNFREE_FAKE_LOG"`));
    try {
      const result = runScript("scripts/package-homebrew-artifacts.sh", ["linux-x64", "darwin-arm64"], {
        ...ON,
        RUNFREE_SKIP_CHECKSUM: "1",
        RUNFREE_FAKE_REAL_SHA: "1",
        RUNFREE_VM_PARTS_DIR: vmPartsFolder(),
        RUNFREE_VM_PROXY_BUILD: PROXY_BUILD,
      });
      expect(result.status, result.stderr).toBe(0);
      const compiled = fs.readFileSync(fakeLog, "utf8").split("\n").filter((l) => l.startsWith("compiled with"));
      // The target's own manifest, with the proxy build label beside it (OLD-2).
      expect(compiled).toEqual([
        expect.stringMatching(new RegExp(`vm-parts-manifest\\.ts module .*vm-parts/libexec/runfree/0\\.1\\.0 0\\.1\\.0 linux-x64 --proxy-build ${PROXY_BUILD}$`)),
        expect.stringMatching(/vm-parts-manifest\.ts module-empty$/),
      ]);
      expect(fs.readFileSync(module, "utf8")).toBe(before);
    } finally {
      fs.writeFileSync(module, before);
    }
  });

  test("ad-hoc signing script signs and repacks bin/runfree", () => {
    installFakeMacSigningTools();
    const buildDir = path.join(artifactDir, "build/darwin-arm64");
    fs.mkdirSync(buildDir, { recursive: true });
    const binary = path.join(buildDir, "bin/runfree");
    fs.mkdirSync(path.dirname(binary), { recursive: true });
    fs.writeFileSync(binary, "#!/usr/bin/env bash\ncase \"${1:-}\" in help) exit 0 ;; *) exit 0 ;; esac\n");
    fs.chmodSync(binary, 0o755);

    const result = runScript("scripts/sign-adhoc-macos-target.sh", ["darwin-arm64"], {
      ...ON,
      RUNFREE_RELEASE_VERSION: "0.1.0",
    });

    expect(result.status, result.stderr).toBe(0);
    expect(fs.existsSync(path.join(artifactDir, "runfree-0.1.0-darwin-arm64.tar.gz"))).toBe(true);
    const log = fs.readFileSync(fakeLog, "utf8");
    expect(log).toContain(`--identifier ${expectedIdentifier}`);
    expect(log).toContain("--sign -");
    // An ad-hoc binary cannot pass Gatekeeper assessment and carries no ticket.
    // Running either tool here would fail every release, or worse, appear to
    // prove something it does not.
    expect(log).not.toContain("spctl");
    expect(log).not.toContain("xcrun");
    // The repacked archive has to match the shape the unsigned packaging path
    // produced, and the identifier is checked again on what comes back out.
    expect(log).toMatch(/tar -C .*build\/darwin-arm64 -czf .*runfree-0\.1\.0-darwin-arm64\.tar\.gz bin\/runfree LICENSE NOTICE$/m);
    const displays = log.split("\n").filter((line) => line.startsWith("codesign --display"));
    expect(displays).toHaveLength(2);
    expect(displays[1]).toContain("final-artifact/bin/runfree");
    // With no notarization ticket, the checksum is the release's only
    // integrity evidence, so it has to exist.
    expect(fs.existsSync(path.join(artifactDir, "runfree-0.1.0-darwin-arm64.tar.gz.sha256"))).toBe(true);
  });

});

describe("cutover switch (D33)", () => {
  const stage = (args: string[], env: NodeJS.ProcessEnv = {}) =>
    childProcess.spawnSync("bash", [path.join(repoRoot, "scripts/stage-release-archive.sh"), ...args], {
      encoding: "utf8",
      env: { ...process.env, RUNFREE_VM_RELEASE_LAYOUT: "", ...env },
    });

  test("is off in the tree: today's single-file layout and no target carries VM parts", () => {
    expect(stage(["binary-member"]).stdout).toBe("runfree\n");
    expect(stage(["members"]).stdout).toBe("runfree\nLICENSE\nNOTICE\n");
    expect(stage(["members", "linux-x64", "0.1.0"]).stdout).toBe("runfree\nLICENSE\nNOTICE\n");
    expect(stage(["has-vm-parts", "linux-x64"]).status).toBe(1);
  });

  test("on: bin/runfree, and the parts folder on linux-x64 only", () => {
    expect(stage(["binary-member"], ON).stdout).toBe("bin/runfree\n");
    expect(stage(["members", "linux-x64", "0.1.0"], ON).stdout).toBe("bin/runfree\nLICENSE\nNOTICE\nlibexec/runfree/0.1.0\n");
    expect(stage(["members", "darwin-arm64", "0.1.0"], ON).stdout).toBe("bin/runfree\nLICENSE\nNOTICE\n");
    expect(stage(["has-vm-parts", "linux-x64"], ON).status).toBe(0);
  });

  test("refuses any other switch value", () => {
    const result = stage(["members"], { RUNFREE_VM_RELEASE_LAYOUT: "yes" });
    expect(result.status).toBe(2);
    expect(result.stderr).toContain("must be 0 or 1");
  });
});

// Review F7, with the real tools: two stagings that differ only in file times,
// group write and owner names give byte-identical VM-target archives.
const gnuTar = /GNU tar/.test(childProcess.spawnSync("tar", ["--version"], { encoding: "utf8" }).stdout ?? "");
describe.skipIf(!gnuTar)("deterministic VM-target archive (real GNU tar)", () => {
  const roots: string[] = [];
  afterEach(() => {
    for (const d of roots.splice(0)) fs.rmSync(d, { recursive: true, force: true });
  });

  function staged(variant: number): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-pack-"));
    roots.push(dir);
    const files: Record<string, string> = { "bin/runfree": "bin", LICENSE: "l", NOTICE: "n", "libexec/runfree/0.1.0/z/k": "k", "libexec/runfree/0.1.0/a/a": "a" };
    for (const [name, content] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      fs.writeFileSync(path.join(dir, name), content, { mode: name === "bin/runfree" ? 0o755 : 0o644 });
    }
    if (variant === 2) {
      fs.utimesSync(path.join(dir, "libexec/runfree/0.1.0/z/k"), 978307200, 978307200);
      fs.chmodSync(path.join(dir, "LICENSE"), 0o664);
    }
    return dir;
  }

  test("pack writes the same bytes for the same members", () => {
    const out = (n: number) => {
      const archive = path.join(staged(n), `out-${n}.tar.gz`);
      const r = childProcess.spawnSync("bash", [path.join(repoRoot, "scripts/stage-release-archive.sh"), "pack", path.dirname(archive), "linux-x64", "0.1.0", archive], {
        encoding: "utf8",
        env: { ...process.env, ...ON },
      });
      expect(r.status, r.stderr).toBe(0);
      return fs.readFileSync(archive);
    };
    const first = out(1);
    expect(out(2).equals(first)).toBe(true);
    // gzip -n: no name and a zero time in the gzip header.
    expect(first.readUInt32LE(4)).toBe(0);
    expect(first[3] & 0x08).toBe(0);
    const listing = childProcess.execFileSync("tar", ["-tvzf", "-"], { input: first, encoding: "utf8" });
    expect(listing.split("\n")[0]).toMatch(/^-rwxr-xr-x 0\/0 .* 1970-01-01 00:00 bin\/runfree$/);
    expect(listing).not.toMatch(/out-1/);
  });
});
