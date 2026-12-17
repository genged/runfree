// Developer switches (VM runtime spec VM-SEL-1, D26).
//
// Some host environment variables exist for developers and tests only, such
// as `RUNFREE_BACKEND`. A release build must not read them: the release
// `bun build --compile` defines `RUNFREE_DEV_SWITCHES=false`
// (`scripts/package-homebrew-artifacts.sh`), and each switch then refuses to
// run when its variable is set. Run from source, and in a developer binary
// (`pnpm build:bin`), the identifier is not defined, so the switches are on.

declare const RUNFREE_DEV_SWITCHES: boolean | undefined;

/** False only in a release build. */
export const DEV_SWITCHES_ENABLED: boolean = typeof RUNFREE_DEV_SWITCHES === "undefined" || RUNFREE_DEV_SWITCHES !== false;
