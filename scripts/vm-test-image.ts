// The agent test image of the macOS VM suite (plan phase M, M1; `make
// vm-test-image-darwin-arm64`, then RUNFREE_VM_TEST_IMAGE for `make
// test-runtime-vm-mac`). The Linux suite makes its image itself with the
// host's `mkfs.ext4 -d` (tests/runtime/vm/fixture.ts `makeAgentImage`); macOS
// ships no mkfs.ext4 and its guest is arm64, so this image is made in the
// parts Dockerfile instead (target `test-image-darwin-arm64`), on either host:
//
//   the same file tree (fixture.ts `agentImageTree`)
//     + the guest test tools built for arm64 (vsockbridge's examples, with
//       the pinned Rust image and the checked rust-std the parts build uses)
//     -> mkfs.ext4 -d, files owned by uid 1000
//
//   vm-test-image.ts <out.ext4>
//
// Test-only: never a VM part, never in a release archive. Needs Docker and
// the pinned BuildKit builder (the parts build creates the same one).

import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { agentImageTree } from "../tests/runtime/vm/fixture.ts";
import { ensureBuilder, fetchCheckedRustStd, vmPartsBuilderName } from "./build-vm-parts.ts";
import { parseDarwinArm64Inputs } from "./vm-parts.ts";

const repoRoot = path.resolve(new URL("..", import.meta.url).pathname);
const vmRuntimeRoot = path.join(repoRoot, "packages/vm-runtime");
const IMAGE_NAME = "agent-test.ext4";

async function main(argv: readonly string[]): Promise<number> {
  const [out] = argv;
  if (out === undefined || argv.length !== 1) {
    console.error("usage: vm-test-image.ts <out.ext4>");
    return 2;
  }
  const inputs = parseDarwinArm64Inputs(JSON.parse(fs.readFileSync(path.join(repoRoot, "packages/agent-runtime/runtime-inputs.lock.json"), "utf8")));
  const rustStd = await fetchCheckedRustStd(inputs.rustStd, path.join(repoRoot, "dist/vm-parts-cache/rust-std"));
  ensureBuilder(inputs.base);
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "rf-vm-test-image-"));
  try {
    // Only what the three test-image stages and `vendor` read.
    const context = path.join(work, "context");
    fs.mkdirSync(path.join(context, "rust-std"), { recursive: true });
    fs.copyFileSync(path.join(vmRuntimeRoot, "Dockerfile"), path.join(context, "Dockerfile"));
    fs.copyFileSync(rustStd, path.join(context, "rust-std", "rust-std.tar.gz"));
    const crates = path.join(vmRuntimeRoot, "crates");
    fs.cpSync(crates, path.join(context, "crates"), {
      recursive: true,
      filter: (src) => {
        const rel = path.relative(crates, src).split(path.sep);
        return !rel.includes("target") && !rel.includes(".cargo");
      },
    });
    agentImageTree(path.join(context, "test-image-tree"), []);
    const built = path.join(work, "out");
    const result = childProcess.spawnSync(
      "docker",
      [
        "buildx", "build", "--builder", vmPartsBuilderName(inputs.base), "--platform", "linux/amd64",
        "--build-arg", `RUNFREE_VM_RUST_IMAGE=${inputs.base.rustImage}`,
        "--build-arg", `RUNFREE_VM_UBUNTU_IMAGE=${inputs.base.ubuntuImage}`,
        "--target", "test-image-darwin-arm64", "--output", `type=local,dest=${built}`, context,
      ],
      { stdio: "inherit" },
    );
    if (result.error) throw result.error;
    if (result.status !== 0) throw new Error(`docker build of the darwin-arm64 test image failed (exit ${result.status})`);
    fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
    fs.copyFileSync(path.join(built, IMAGE_NAME), path.resolve(out));
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
  console.log(`agent test image: ${out}`);
  return 0;
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  },
);
