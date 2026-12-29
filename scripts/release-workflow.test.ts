// Structure of the release workflow itself: the job graph, what each job checks
// out, where privileged inputs are allowed, and that every action is pinned.
//
// The behavior of each gate is tested by running its script
// (release-eligibility, release-coordination, release-publication,
// release-scripts). What is left here is what only the workflow file can say,
// and these assertions are scoped to one job at a time: the previous version of
// this file used `/build-macos:[\s\S]*target: darwin-arm64/`, which is satisfied
// by text belonging to any later job.

import fs from "node:fs";
import path from "node:path";
import { describe, expect, test } from "vitest";

const repoRoot = path.resolve(new URL("..", import.meta.url).pathname);

function readRepoFile(relativePath: string): string {
  return fs.readFileSync(path.join(repoRoot, relativePath), "utf8");
}

/** Splits a workflow's `jobs:` mapping into one text block per job id. */
function jobs(workflow: string): Record<string, string> {
  const lines = workflow.split("\n");
  const start = lines.findIndex((line) => line === "jobs:");
  if (start < 0) throw new Error("workflow has no jobs: block");

  const blocks: Record<string, string> = {};
  let current: string | null = null;
  for (const line of lines.slice(start + 1)) {
    const header = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(line);
    if (header) {
      current = header[1];
      blocks[current] = "";
      continue;
    }
    if (/^\S/.test(line) && line.trim() !== "") break;
    if (current) blocks[current] += `${line}\n`;
  }
  return blocks;
}

const releaseWorkflow = readRepoFile(".github/workflows/release-lane.yml");
const releaseRouter = readRepoFile(".github/workflows/release.yml");
const releaseJobs = jobs(releaseWorkflow);

describe("release workflow", () => {
  test("resolves the tag once and binds every later job to that SHA", () => {
    expect(releaseJobs.resolve).toContain("run: scripts/resolve-release-tag.sh");
    expect(releaseJobs.resolve).toContain("sha: ${{ steps.release.outputs.sha }}");

    expect(releaseJobs.verify).toContain("ref: ${{ needs.resolve.outputs.sha }}");
    for (const jobId of ["prepare", "build", "publish"]) {
      expect(releaseJobs[jobId], `${jobId} must check out the resolved SHA`).toContain(
        "ref: ${{ needs.resolve.outputs.sha }}",
      );
      // Checking out the tag again in a later job re-resolves a mutable pointer.
      expect(releaseJobs[jobId], `${jobId} must not re-resolve the tag`).not.toContain(
        "ref: ${{ needs.resolve.outputs.tag }}",
      );
    }
  });

  test("orders the gates so nothing is built before verification passes", () => {
    expect(releaseJobs.prepare).toContain("needs: resolve");
    expect(releaseJobs.prepare).toContain("run: bash scripts/prepare-release.sh");
    expect(releaseJobs.verify).toContain("needs: [resolve, prepare]");
    expect(releaseJobs.verify).toContain("if: needs.prepare.outputs.ready == 'true'");
    expect(releaseJobs.resolve).toContain("EXPECTED_SHA: ${{ inputs.sha }}");

    expect(releaseJobs.build).toContain("needs: [resolve, prepare, verify]");
    expect(releaseJobs.publish).toContain("needs: [resolve, prepare, verify, build]");
  });

  test("runs the Test workflow's verification lane before release", () => {
    // One definition of "this commit works": the release cannot pass a commit
    // that Test fails, as v0.5.1 did when the release ran unit tests alone.
    expect(releaseJobs.verify).toContain("uses: ./.github/workflows/verify.yml");
    expect(releaseJobs.verify).toContain("artifact-namespace: ${{ needs.resolve.outputs.tag }}");
  });

  test("takes the build matrix from the central release target list", () => {
    expect(releaseJobs.build).toContain("include: ${{ fromJSON(needs.resolve.outputs.targets) }}");
    // No target is spelled out in the workflow, so the list cannot disagree with
    // what packaging, signing, checksums, and the installer use.
    expect(releaseWorkflow).not.toContain("target: darwin-arm64");
    expect(releaseWorkflow).not.toContain("darwin-x64");
    expect(releaseWorkflow).not.toContain("runs-on: macos-latest");
  });

  test("installs pnpm and workspace dependencies in every job that builds or tests", () => {
    expect(releaseJobs.build).toContain("uses: pnpm/action-setup@");
    expect(releaseJobs.build).toContain("run: pnpm install --frozen-lockfile");
    // Packaging shells out to pnpm; Node and Bun from another job do not supply
    // the workspace.
    expect(releaseJobs.build.indexOf("pnpm install --frozen-lockfile")).toBeLessThan(
      releaseJobs.build.indexOf("scripts/package-homebrew-artifacts.sh"),
    );
  });

  test("publishes the downloaded archives after re-checking the tag, and never rebuilds them", () => {
    const publish = releaseJobs.publish;
    const unmovedIndex = publish.indexOf("scripts/require-unmoved-tag.sh");
    const downloadIndex = publish.indexOf("uses: actions/download-artifact@");
    const publishIndex = publish.indexOf("scripts/publish-release-assets.sh");

    expect(unmovedIndex).toBeGreaterThanOrEqual(0);
    expect(downloadIndex).toBeGreaterThan(unmovedIndex);
    expect(publishIndex).toBeGreaterThan(downloadIndex);
    expect(publish).toContain("scripts/checksum-release-artifacts.sh");
    expect(publish).not.toContain("package-homebrew-artifacts.sh");
    expect(publish).not.toContain("sign-adhoc-macos-target.sh");
    expect(publish).toMatch(/permissions:\n\s+contents: write/);
  });

  test("serializes by resolved tag so two runs cannot publish the same tag at once", () => {
    expect(releaseRouter).toMatch(/concurrency:\n\s+group: release-\$\{\{ matrix.tag \}\}\n\s+cancel-in-progress: false/);
    expect(releaseRouter).toContain("queue: max");
    expect(releaseRouter).toContain("uses: ./.github/workflows/release-lane.yml");
    expect(releaseRouter).toContain("sha: ${{ matrix.sha }}");
    expect(releaseRouter).toContain("if: needs.discover.outputs.targets != '[]'");
    expect(releaseRouter).toContain("github.event_name == 'workflow_dispatch' && inputs.replace_assets || false");
  });

  test("isolates uploads and downloads per tag", () => {
    const candidateName = "name: release_${{ needs.resolve.outputs.tag }}_${{ matrix.target }}";
    expect(releaseJobs.build).toContain(candidateName);
    expect(releaseJobs.publish).toContain("pattern: release_${{ needs.resolve.outputs.tag }}_*");
  });

  test("starts only from tag pushes and manual dispatch", () => {
    expect(releaseRouter).not.toContain("workflow_run:");
    expect(releaseRouter).toMatch(/push:\n\s+tags:/);
    expect(releaseRouter).toContain("workflow_dispatch:");
  });

  test("signs only macOS candidates, and accepts Linux candidates by running them", () => {
    const build = releaseJobs.build;
    const signIndex = build.indexOf("scripts/sign-adhoc-macos-target.sh");
    expect(build.lastIndexOf("if: startsWith(matrix.target, 'darwin-')", signIndex)).toBeGreaterThan(
      build.lastIndexOf("- name:", signIndex),
    );

    // The per-target hash is recorded first, so the candidate check verifies the
    // exact bytes that the upload step ships.
    const linuxIndex = build.indexOf("if: startsWith(matrix.target, 'linux-')");
    const checksumIndex = build.indexOf("scripts/checksum-release-artifacts.sh", linuxIndex);
    const acceptIndex = build.indexOf("scripts/verify-release-candidate.sh", linuxIndex);
    const uploadIndex = build.indexOf("uses: actions/upload-artifact@");
    expect(linuxIndex).toBeGreaterThan(signIndex);
    expect(checksumIndex).toBeGreaterThan(linuxIndex);
    expect(acceptIndex).toBeGreaterThan(checksumIndex);
    expect(uploadIndex).toBeGreaterThan(acceptIndex);
  });

  test("builds the VM parts twice and compares them before linux-x64 packaging (D22)", () => {
    const build = releaseJobs.build;
    const partsIndex = build.indexOf("make vm-parts-reproducible");
    const packageIndex = build.indexOf("run: scripts/package-homebrew-artifacts.sh");
    expect(partsIndex).toBeGreaterThan(0);
    expect(build.lastIndexOf("if: matrix.target == 'linux-x64'", partsIndex)).toBeGreaterThan(build.lastIndexOf("- name:", partsIndex));
    expect(packageIndex).toBeGreaterThan(partsIndex);
    expect(build.slice(build.lastIndexOf("- name:", packageIndex), packageIndex)).toContain(
      "RUNFREE_VM_PARTS_DIR: ${{ github.workspace }}/dist/vm-parts/libexec/runfree/${{ needs.resolve.outputs.version }}",
    );
  });

  test("until the cutover the VM parts are checked, then discarded; the release never flips the layout switch (D33)", () => {
    const build = releaseJobs.build;
    const step = build.slice(build.indexOf("make vm-parts-reproducible"));
    // From the cutover on, packaging also gets the proxy build label the parts build wrote (OLD-2).
    expect(step.slice(0, step.indexOf("- name:"))).toMatch(
      /make vm-parts-reproducible\n\s+if scripts\/stage-release-archive\.sh has-vm-parts linux-x64; then\n(?:\s+#.*\n)?\s+printf 'RUNFREE_VM_PROXY_BUILD=%s\\n' "\$\(cat dist\/vm-parts\/proxy-build\)" >> "\$\{GITHUB_ENV\}"\n\s+else\n\s+make vm-parts-clean\n\s+fi/,
    );
    expect(releaseWorkflow).not.toContain("RUNFREE_VM_RELEASE_LAYOUT");
    expect(fs.readFileSync(path.join(repoRoot, "scripts/stage-release-archive.sh"), "utf8")).toMatch(/^vm_release_layout="\$\{RUNFREE_VM_RELEASE_LAYOUT:-0\}"$/m);
  });

  test("darwin-arm64 VM parts (phase M): guest parts on Linux after verify, the Mac helpers on the darwin-arm64 runner, then discarded; publish does not wait", () => {
    const guest = releaseJobs["vm-parts-darwin-guest"] as string;
    const host = releaseJobs["vm-parts-darwin-host"] as string;
    expect(guest).toContain("needs: [resolve, prepare, verify]");
    expect(guest).toContain("ref: ${{ needs.resolve.outputs.sha }}");
    expect(guest).toContain("run: make vm-parts-darwin-arm64-reproducible");
    // Not a release candidate: publish downloads release_<tag>_* only.
    expect(guest).toContain("name: vm-parts-darwin-arm64_${{ needs.resolve.outputs.tag }}");
    expect(guest).toContain("dist/vm-parts-darwin-arm64/proxy-build");

    expect(host).toContain("needs: [resolve, vm-parts-darwin-guest]");
    expect(host).toContain("ref: ${{ needs.resolve.outputs.sha }}");
    // The runner of the darwin-arm64 row in the central target list.
    const runner = /^darwin-arm64\s+(\S+)/m.exec(readRepoFile("scripts/release-targets.txt"))?.[1];
    expect(host).toContain(`runs-on: ${runner}`);
    const body = shellBodies(host).join("\n");
    const add = body.indexOf("scripts/vm-parts-darwin-host.ts add-helpers");
    const module = body.indexOf('scripts/vm-parts-manifest.ts module "${parts}" "${VERSION}" darwin-arm64 --proxy-build "$(cat dist/vm-parts-darwin-arm64/proxy-build)"');
    const clean = body.indexOf("make vm-parts-clean");
    const diff = body.indexOf("git diff --exit-code -- packages/cli/src/vm/parts-manifest.generated.ts");
    expect(add).toBeGreaterThanOrEqual(0);
    expect(module).toBeGreaterThan(add);
    expect(clean).toBeGreaterThan(module);
    expect(diff).toBeGreaterThan(clean);
    // Nothing from these jobs ships before the cutover.
    expect(releaseJobs.publish).toContain("needs: [resolve, prepare, verify, build]");
    expect(host).not.toContain("upload-artifact");
  });

  test("signs the candidate ad-hoc, with no Apple credentials anywhere in the release", () => {
    expect(shellBodies(releaseWorkflow).filter((body) => body.includes("sign-adhoc-macos-target.sh"))).toHaveLength(1);
    // An ad-hoc binary has no publisher identity and no notarization ticket, so
    // the release needs no signing credentials and no privileged environment,
    // and nothing may claim an assessment such a binary cannot pass.
    expect(releaseWorkflow).not.toContain("secrets.APPLE_");
    expect(releaseWorkflow).not.toContain("environment: release");
    expect(releaseWorkflow).not.toContain("notarytool");
    expect(releaseWorkflow).not.toContain("spctl");
  });

  test("starts from least privilege at the workflow level", () => {
    expect(releaseWorkflow).toMatch(/^permissions:\n {2}contents: read$/m);
  });

  test("passes tag and target inputs through the environment, never spliced into a shell command", () => {
    // `run: scripts/release.sh "${{ inputs.tag }}"` is command injection through
    // a tag name, and a tag is attacker-influenced input in a repository that
    // accepts contributions. Workflow expressions belong in `env:` and `with:`,
    // where the value is passed rather than pasted.
    const offenders = [...shellBodies(releaseWorkflow), ...shellBodies(releaseRouter)].filter((body) => body.includes("${{"));
    expect(offenders).toEqual([]);
  });
});

/** Returns the shell text of every `run:` step, inline scalars and block scalars alike. */
function shellBodies(workflow: string): string[] {
  const lines = workflow.split("\n");
  const bodies: string[] = [];

  for (let index = 0; index < lines.length; index += 1) {
    const match = /^(\s*)run:\s*(.*)$/.exec(lines[index]);
    if (!match) continue;
    const [, indent, inline] = match;
    if (inline !== "|" && inline !== ">" && inline !== "|-" && inline !== ">-") {
      bodies.push(inline);
      continue;
    }
    const block: string[] = [];
    for (let cursor = index + 1; cursor < lines.length; cursor += 1) {
      const line = lines[cursor];
      if (line.trim() !== "" && !line.startsWith(`${indent} `)) break;
      block.push(line);
    }
    bodies.push(block.join("\n"));
  }

  return bodies;
}

describe("release workflow action pinning", () => {
  const workflowDir = path.join(repoRoot, ".github/workflows");
  const workflowFiles = fs.readdirSync(workflowDir).filter((name) => name.endsWith(".yml"));

  test("every workflow file is covered by this check", () => {
    expect(workflowFiles.sort()).toEqual(["build-git-binaries.yml", "check-git-release.yml", "release-lane.yml", "release.yml", "test.yml", "update-apt-pins.yml", "verify.yml"]);
  });

  test.each(workflowFiles)("%s pins every third-party action to a commit SHA", (name) => {
    const workflow = fs.readFileSync(path.join(workflowDir, name), "utf8");
    const uses = [...workflow.matchAll(/uses:\s*(\S+)/g)].map((match) => match[1]);

    expect(uses.length).toBeGreaterThan(0);
    for (const reference of uses) {
      if (reference.startsWith("./")) continue; // a workflow in this repository
      expect(reference, `${reference} must be pinned to a 40-character commit SHA`).toMatch(
        /^[^@]+@[0-9a-f]{40}$/,
      );
    }
  });
});
