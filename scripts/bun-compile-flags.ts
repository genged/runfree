// The `bun build` flags that compile the `runfree` executable, shared by the
// release build (`scripts/build-bin.ts`), the test harnesses that spawn the
// CLI (`tests/support/build-test-bundles.ts`), and, spelled out, the Homebrew
// packaging script (`scripts/package-homebrew-artifacts.sh`; a test keeps it in
// step), so the tests run the same compiled CLI users do.
//
// `--bytecode` stores JavaScriptCore bytecode in the executable, so a start
// skips parsing the bundled CLI: about 20 ms instead of about 80 ms for the
// same executable without it, measured with Bun 1.4.5 on Linux. It needs
// `--format=esm` because the entry uses top-level `await`. Bytecode is tied to
// the Bun that built it, which `bunw` pins through `.bun-version`.
export const BUN_COMPILE_FLAGS = ["--compile", "--bytecode", "--format=esm"] as const;
