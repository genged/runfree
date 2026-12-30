// The shared verification lane, and the per-commit workflow that calls it.
//
// This asserts what the verification lane actually runs. The release lane calls
// it too, at the release SHA (see scripts/release-workflow.test.ts).

import fs from "node:fs";
import path from "node:path";
import { describe, expect, test } from "vitest";

const repoRoot = path.resolve(new URL("..", import.meta.url).pathname);

function readRepoFile(relativePath: string): string {
  return fs.readFileSync(path.join(repoRoot, relativePath), "utf8");
}

describe("test workflow", () => {
  test("cancels superseded PR runs but preserves every main commit's verdict", () => {
    const workflow = readRepoFile(".github/workflows/test.yml");

    expect(workflow).toMatch(/permissions:\n\s+contents: read/);
    expect(workflow).toContain("group: test-${{ github.event_name == 'pull_request' && github.ref || github.sha }}");
    expect(workflow).toContain("cancel-in-progress: ${{ github.event_name == 'pull_request' }}");
  });

  test("runs on every push to the default branch and on pull requests", () => {
    const workflow = readRepoFile(".github/workflows/test.yml");

    expect(workflow).toMatch(/push:\n\s+branches:\n\s+- main/);
    expect(workflow).toContain("pull_request:");
  });

  test("delegates to the shared verification lane rather than restating it", () => {
    const workflow = readRepoFile(".github/workflows/test.yml");

    expect(workflow).toContain("uses: ./.github/workflows/verify.yml");
    expect(workflow).not.toContain("make test-unit");
  });
});

describe("verification lane", () => {
  const workflow = readRepoFile(".github/workflows/verify.yml");

  test("is callable by other workflows at a chosen commit", () => {
    expect(workflow).toMatch(/on:\n\s+workflow_call:/);
    expect(workflow).toMatch(/inputs:\n\s+ref:/);
    expect(workflow).toContain("ref: ${{ inputs.ref }}");
  });

  test("runs static, unit, template, asset, binary, smoke, and packaged CLI gates", () => {
    for (const command of [
      "make test-static",
      "make test-unit",
      "make test-templates",
      "pnpm run generate:assets",
      "git diff --exit-code -- packages/cli/src/embedded-assets.generated.ts",
      "pnpm run build:bin",
      "pnpm run smoke:bin",
      "scripts/run-cli-e2e.sh --no-build",
    ]) {
      expect(workflow).toContain(command);
    }
  });

  test("runs every unit-test file with a module cache of its own", () => {
    // The local default shares one module cache per worker. This lane is
    // where a file that depends on what an earlier file loaded is caught.
    expect(workflow).toMatch(/^env:\n(?: .*\n)*? {2}RUNFREE_TEST_ISOLATE: "1"\n/m);
  });

  test("installs pnpm, Node, and Bun before the build", () => {
    const pnpmIndex = workflow.indexOf("uses: pnpm/action-setup@");
    const bunSetupIndex = workflow.indexOf("uses: oven-sh/setup-bun@");
    const installIndex = workflow.indexOf("run: pnpm install --frozen-lockfile");
    const buildIndex = workflow.indexOf("run: pnpm run build:bin");

    expect(pnpmIndex).toBeGreaterThanOrEqual(0);
    expect(bunSetupIndex).toBeGreaterThan(pnpmIndex);
    expect(installIndex).toBeGreaterThan(bunSetupIndex);
    expect(buildIndex).toBeGreaterThan(installIndex);
    expect(workflow).toContain("RUNFREE_PNPM_VERSION: 10.34.8");
  });

  // `.bun-version` is the one declaration of the Bun that builds the binaries;
  // `./bunw` reads the same file locally, so CI and local builds cannot drift.
  test.each([".github/workflows/verify.yml", ".github/workflows/release-lane.yml"])(
    "%s reads Bun from .bun-version and prints its revision",
    (workflowPath) => {
      const lane = readRepoFile(workflowPath);
      const setupIndex = lane.indexOf("uses: oven-sh/setup-bun@");

      expect(lane).toContain("bun-version-file: .bun-version");
      expect(lane).not.toContain("bun-version:");
      expect(lane).not.toContain("RUNFREE_BUN_VERSION");
      expect(setupIndex).toBeGreaterThanOrEqual(0);
      expect(lane.indexOf("run: bun --revision")).toBeGreaterThan(setupIndex);
    },
  );

  test(".bun-version holds one X.Y.Z version", () => {
    expect(readRepoFile(".bun-version")).toMatch(/^\d+\.\d+\.\d+\n$/);
  });

  // The proxy image compiles the proxy binary with the same Bun (spec D25,
  // plan D-8): the locked `oven/bun` image tag carries `.bun-version`, and the
  // Dockerfile takes its Bun only from that locked build argument.
  test("the proxy image's Bun build stage uses the .bun-version Bun", () => {
    const version = readRepoFile(".bun-version").trim();
    const lock = JSON.parse(readRepoFile("packages/agent-runtime/runtime-inputs.lock.json")) as {
      images: { bun: { ref: string } };
    };
    expect(lock.images.bun.ref).toMatch(new RegExp(`^oven/bun:${version.replaceAll(".", "\\.")}-slim@sha256:[a-f0-9]{64}$`));
    const dockerfile = readRepoFile("packages/proxy/Dockerfile");
    expect(dockerfile).toContain("FROM ${RUNFREE_BUN_IMAGE} AS proxy-build");
    expect(dockerfile).not.toMatch(/oven\/bun|bun-version|BUN_VERSION/);
  });

  test("stays unprivileged, because it runs on pull requests from forks", () => {
    expect(workflow).toMatch(/permissions:\n\s+contents: read/);
    expect(workflow).not.toContain("contents: write");
    expect(workflow).not.toContain("secrets.");
    expect(workflow).not.toContain("environment: release");
  });
});

describe("pinned Git", () => {
  test("the Test workflow runs make test-git on Linux and macOS", () => {
    const workflow = readRepoFile(".github/workflows/test.yml");

    expect(workflow).toContain("run: make test-git");
    expect(workflow).toContain("runner: [ubuntu-24.04, macos-15]");
  });

  describe("the binaries workflow", () => {
    const workflow = readRepoFile(".github/workflows/build-git-binaries.yml");
    const publishJob = workflow.slice(workflow.indexOf("\n  publish:"));

    test("builds all four platforms and runs the matrix on each build before publishing", () => {
      for (const platform of ["linux-x64", "linux-arm64", "darwin-arm64", "darwin-x64"]) {
        expect(workflow).toContain(`platform: ${platform}`);
      }
      expect(workflow.indexOf("run: make test-git")).toBeGreaterThan(workflow.indexOf("scripts/build-git.ts"));
      expect(workflow.indexOf("run: make test-git")).toBeLessThan(workflow.indexOf("\n  publish:"));
    });

    test("publishes only from this repository, only on a tag push, and only the job that publishes can write", () => {
      expect(workflow).toMatch(/^permissions:\n\s+contents: read/m);
      expect(workflow.slice(0, workflow.indexOf("\n  publish:"))).not.toContain("contents: write");
      expect(publishJob).toContain("if: github.event_name == 'push' && github.repository == 'genged/runfree'");
      expect(publishJob).toContain("contents: write");
    });

    // scripts/install.sh resolves releases/latest; a test-binary release must
    // never become it.
    test("publishes a prerelease that never becomes the latest release", () => {
      expect(publishJob).toContain("--prerelease --latest=false");
      expect(publishJob).toContain("--verify-tag");
    });
  });

  describe("the new-Git check", () => {
    const workflow = readRepoFile(".github/workflows/check-git-release.yml");

    test("runs weekly, only in this repository, and can open issues but not write code", () => {
      expect(workflow).toMatch(/schedule:\n\s+- cron: /);
      expect(workflow).toContain("if: github.repository == 'genged/runfree'");
      expect(workflow).toMatch(/^permissions:\n\s+contents: read/m);
      expect(workflow).toContain("issues: write");
      expect(workflow).not.toContain("contents: write");
      expect(workflow).not.toContain("secrets.");
    });

    test("opens an issue only for a newer Git, once per version", () => {
      expect(workflow).toContain("scripts/git-bins-update.ts latest");
      expect(workflow).toContain("if: steps.versions.outputs.newer == 'yes'");
      expect(workflow).toContain("--state all");
    });
  });

  describe("the Ubuntu package update", () => {
    const workflow = readRepoFile(".github/workflows/update-apt-pins.yml");
    const writer = workflow.slice(workflow.indexOf("\n  open-pr:"));
    const readers = workflow.slice(0, workflow.indexOf("\n  open-pr:"));

    test("runs weekly, only on main in this repository, without stored secrets", () => {
      expect(workflow).toMatch(/schedule:\n\s+- cron: /);
      expect(workflow).toContain("if: github.repository == 'genged/runfree' && github.ref == 'refs/heads/main'");
      expect(workflow).not.toContain("secrets.");
    });

    test("the jobs that run npm packages cannot write and keep no token", () => {
      expect(readers).toMatch(/^permissions:\n {2}contents: read\n/m);
      expect(readers).not.toMatch(/: write$/m);
      expect(readers.match(/actions\/checkout@/g)).toHaveLength(2);
      expect(readers.match(/persist-credentials: false/g)).toHaveLength(2);
    });

    test("the job that can write runs no npm package, and checks the files before it commits", () => {
      expect(writer).toContain("contents: write");
      expect([...writer.matchAll(/uses: (\S+)@/g)].map((match) => match[1])).toEqual(["actions/checkout", "actions/download-artifact"]);
      // The pull request text names one command for the reader.
      expect(writer.replace("`make test-runtime-core`", "")).not.toMatch(/\b(pnpm|npm|npx|node|tsx|bun|make)\b/);
      const check = writer.indexOf("scripts/accept-apt-pins.sh");
      expect(check).toBeGreaterThan(0);
      expect(writer.indexOf("git commit")).toBeGreaterThan(check);
    });
  });
});
