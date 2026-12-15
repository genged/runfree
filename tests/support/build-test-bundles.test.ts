import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

import { BUN_COMPILE_FLAGS } from "../../scripts/bun-compile-flags.ts";
import { buildAll, LIVE_BUNDLES, UNIT_BUNDLES } from "./build-test-bundles.ts";
import { CLI_BINARY_PATH } from "./prebuilt-entry.ts";

let tmp: string;

function executable(filePath: string, content: string): void {
  fs.writeFileSync(filePath, content, { mode: 0o755 });
}

beforeEach(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-test-bundles-")));
});

afterEach(() => {
  vi.restoreAllMocks();
  fs.rmSync(tmp, { recursive: true, force: true });
});

describe("test bundle setup", () => {
  test("falls back to tsx with bunw's first stderr line when bunw cannot provide Bun", () => {
    const bunw = path.join(tmp, "bunw");
    executable(
      bunw,
      "#!/bin/sh\necho 'bunw: cannot read https://registry.example/@oven/bun-x/1.3.14: curl exit 6' >&2\necho 'bunw: no Bun was run.' >&2\nexit 1\n",
    );
    const outfile = path.join(tmp, "out", "stale.mjs");
    fs.mkdirSync(path.dirname(outfile));
    fs.writeFileSync(outfile, "stale bundle");
    const stderr = vi.spyOn(process.stderr, "write").mockImplementation(() => true);

    buildAll([{ entry: path.join(tmp, "entry.ts"), outfile, external: [] }], bunw);

    expect(fs.existsSync(outfile)).toBe(false);
    const written = stderr.mock.calls.map(([chunk]) => String(chunk)).join("");
    expect(written).toBe(
      "test bundles: ./bunw could not provide the declared Bun (bunw: cannot read https://registry.example/@oven/bun-x/1.3.14: curl exit 6); subprocess tests will spawn through tsx (slower)\n",
    );
  });

  test("builds with the Bun in bunw's directory, not the Bun on PATH", () => {
    const binDir = path.join(tmp, "declared-bin");
    fs.mkdirSync(binDir);
    // The fake Bun writes its marker to the staging --outfile it is given.
    executable(
      path.join(binDir, "bun"),
      '#!/bin/sh\nfor arg in "$@"; do case "$arg" in --outfile=*) printf declared > "${arg#--outfile=}" ;; esac; done\n',
    );
    const bunw = path.join(tmp, "bunw");
    executable(bunw, `#!/bin/sh\n[ "$1" = --print-bin-dir ] || exit 2\necho '${binDir}'\n`);
    const outfile = path.join(tmp, "out", "bundle.mjs");

    buildAll([{ entry: path.join(tmp, "entry.ts"), outfile, external: [] }], bunw);

    expect(fs.readFileSync(outfile, "utf8")).toBe("declared");
  });

  test("a compiled entry gets exactly the release compile flags, not the Node bundle flags", () => {
    const binDir = path.join(tmp, "declared-bin");
    fs.mkdirSync(binDir);
    const argsLog = path.join(tmp, "args");
    // Records its argv, one per line, and writes the staging --outfile.
    executable(
      path.join(binDir, "bun"),
      `#!/bin/sh\nfor arg in "$@"; do printf '%s\\n' "$arg" >> '${argsLog}'; case "$arg" in --outfile=*) printf binary > "\${arg#--outfile=}" ;; esac; done\n`,
    );
    const bunw = path.join(tmp, "bunw");
    executable(bunw, `#!/bin/sh\necho '${binDir}'\n`);
    const entry = path.join(tmp, "entry.ts");
    const outfile = path.join(tmp, "out", "runfree");

    buildAll([{ entry, outfile, external: [], compile: true }], bunw);

    const args = fs.readFileSync(argsLog, "utf8").trim().split("\n");
    expect(args.slice(0, 2 + BUN_COMPILE_FLAGS.length)).toEqual(["build", entry, ...BUN_COMPILE_FLAGS]);
    expect(args.filter((arg) => arg === "--target=node" || arg.startsWith("--sourcemap"))).toEqual([]);
    expect(fs.readFileSync(outfile, "utf8")).toBe("binary");
  });

  test("both suites spawn the CLI as the compiled executable", () => {
    for (const bundles of [UNIT_BUNDLES, LIVE_BUNDLES]) {
      expect(bundles.filter((spec) => spec.outfile === CLI_BINARY_PATH)).toEqual([
        expect.objectContaining({ compile: true }),
      ]);
    }
  });

  test("the Homebrew packaging script compiles with the same flags as the release build", () => {
    const script = fs.readFileSync(path.join(__dirname, "..", "..", "scripts", "package-homebrew-artifacts.sh"), "utf8");
    expect(script).toContain(`--compile --bytecode --format=esm \\`);
    expect(BUN_COMPILE_FLAGS.join(" ")).toBe("--compile --bytecode --format=esm");
  });

  test("a bundle build failure with the declared Bun still fails the run", () => {
    const binDir = path.join(tmp, "declared-bin");
    fs.mkdirSync(binDir);
    executable(path.join(binDir, "bun"), "#!/bin/sh\necho 'cannot bundle' >&2\nexit 1\n");
    const bunw = path.join(tmp, "bunw");
    executable(bunw, `#!/bin/sh\necho '${binDir}'\n`);

    expect(() =>
      buildAll([{ entry: path.join(tmp, "entry.ts"), outfile: path.join(tmp, "out", "b.mjs"), external: [] }], bunw),
    ).toThrow(/test bundle build failed[\s\S]*cannot bundle/);
  });
});
