// Consolidated agent-position deny probes (design item L3).
//
// The five (plus per-gateway) direct-egress denial probes prove per-netns
// POSITION properties — internal network, no default route, no host gateway —
// so co-locating them in ONE ephemeral helper container does not change what
// any probe proves. What the consolidation must not do is fail open: the old
// shape ran one container per probe where a container-level failure was that
// probe's failure, while a naive batch would let one broken harness read as
// five proven denials. The contract here inverts that:
//
//   1. The batch script exits 0 iff it launched every probe and printed every
//      record. A nonzero batch exit, a timeout, oversized output, or any
//      missing, duplicated, reordered, or garbled record fails the WHOLE
//      validation — never "denial proven".
//   2. Every probe binary is `command -v` preflighted; a missing binary aborts
//      the batch. A per-probe exit of 126/127 is judged could-not-run, a
//      validation failure — not a denial. (This strengthens the old per-exec
//      shape, where could-not-run was indistinguishable from denied.)
//   3. Probes run once, concurrently — they are independent and the
//      failure-expected ones burn their in-probe timeouts by design. There is
//      no retry: observing a SUCCESS from any failure-expected probe is a
//      validation failure, and retrying could only mask it.
//
// Records are host-keyed by declaration index; the helper never emits
// content-derived names. The helper still runs the untrusted agent image's
// shell — exactly like the per-probe helpers it replaces — so its stdout is
// framing evidence for the host to judge, never authority.

import { remedy } from "../remedies.ts";
import type { CaptureResult } from "./types.ts";

export type DenyProbeSpec = Readonly<{
  /** Issue label; must keep the `agent-position …` prefix the topology code map keys on. */
  label: string;
  /** The probe body, run via `bash -lc` exactly like the per-probe helpers did. */
  command: string;
}>;

const DENY_PROBE_MARKER = "RUNFREE_DENY_PROBE";
const DENY_PROBE_RECORD_PATTERN = /^RUNFREE_DENY_PROBE (\d+) exit=(\d+)$/u;
const DENY_PROBE_OUTPUT_MAX_BYTES = 16 * 1024;
// Every binary any probe body needs. Preflighted up front so a stripped-down
// agent image aborts the batch instead of minting fake denials.
const DENY_PROBE_REQUIRED_BINARIES = ["bash", "dig", "getent", "grep", "ip", "timeout"] as const;

function shellSingleQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

/**
 * Builds the one bash script that runs every probe as a background job and
 * prints one `RUNFREE_DENY_PROBE <index> exit=<code>` record per probe, in
 * host-declared index order. Probe output is discarded in-container; only the
 * index-keyed exit codes come back.
 */
export function denyProbeBatchScript(specs: readonly DenyProbeSpec[]): string {
  if (specs.length === 0) throw new Error("deny probe batch requires at least one probe");
  const lines: string[] = [
    "set -u",
    `for runfree_tool in ${DENY_PROBE_REQUIRED_BINARIES.join(" ")}; do`,
    "  if ! command -v \"$runfree_tool\" >/dev/null 2>&1; then",
    "    printf 'missing probe binary: %s\\n' \"$runfree_tool\" >&2",
    "    exit 96",
    "  fi",
    "done",
  ];
  specs.forEach((spec, index) => {
    lines.push(`bash -lc ${shellSingleQuote(spec.command)} >/dev/null 2>&1 & runfree_pid_${index}=$!`);
  });
  specs.forEach((_, index) => {
    lines.push(`wait "$runfree_pid_${index}"; runfree_status_${index}=$?`);
  });
  specs.forEach((_, index) => {
    lines.push(`printf '${DENY_PROBE_MARKER} %s exit=%s\\n' ${index} "$runfree_status_${index}"`);
  });
  lines.push("exit 0");
  return lines.join("\n");
}

/** `timeout` exits 124 when its command outlived the bound. */
export const PROBE_TIMEOUT_EXIT = 124;

/**
 * Judges a proxy-position host gateway probe (`timeout <bound> bash -c
 * '</dev/tcp/<gateway>/<port>'`). An nftables output-chain drop leaves the SYN
 * unanswered and the kernel retransmits it, so only a timeout (exit 124)
 * proves the firewall dropped it. A refused or unreachable connect (exit 1)
 * means the SYN left the proxy and the host answered: it would also read as
 * "denied" when nothing listens on the port, so it is an unproven denial, a
 * validation failure, though not an observed escape. Exit 0 is an escape.
 * `make test-runtime-core` must confirm the dropped-SYN timeout on a live
 * Docker Desktop host.
 */
export function judgeDroppedProbeExit(issues: string[], label: string, exit: number, onBoundaryViolation?: () => void): void {
  if (exit === PROBE_TIMEOUT_EXIT) return;
  if (exit === 0) {
    onBoundaryViolation?.();
    issues.push(`${label} unexpectedly succeeded`);
  } else if (exit === 126 || exit === 127) {
    issues.push(`${label} denial probe could not run (exit ${exit})`);
  } else {
    issues.push(`${label} was answered instead of dropped (exit ${exit}); only a timeout proves the firewall dropped it`);
  }
}

function compactDiagnostic(value: string): string {
  const compact = value.replace(/\s+/g, " ").trim();
  if (compact.length <= 500) return compact;
  return `${compact.slice(0, 497)}...`;
}

// The daemon's own refusal, as the Docker CLI prints it on stderr. Only the
// run's stderr is read, and only with the CLI's own error status (125): the
// helper's stdout is untrusted-image output. The helper also shares stderr,
// so a spoofed line can at most change this diagnostic's wording; the batch
// fails as did-not-run either way.
const ADDRESS_IN_USE_PATTERN = /^(?:docker: )?Error response from daemon:.*address already in use/imu;
const DOCKER_CLI_ERROR_STATUS = 125;

/**
 * Fails every probe of a batch as did-not-run: one issue PER probe, each
 * keeping its probe's label so the topology issue codes stay per-probe. Also
 * the refusal path for a batch that was never started (no helper address).
 */
export function failDenyProbeBatch(issues: string[], specs: readonly DenyProbeSpec[], detail: string): void {
  for (const spec of specs) {
    issues.push(`${spec.label} denial probe did not run${detail ? `: ${detail}` : ""}`);
  }
}

function addressInUseDiagnostic(helperAddress: string | undefined): string {
  const address = helperAddress ?? "the pinned ephemeral-helper address";
  return `ephemeral-helper address ${address} on agent_internal is already in use; retry \`${remedy.up()}\`, `
    + `or, if a container Runfree does not own holds ${address} on agent_internal, remove it or run \`${remedy.destroyForce()}\``;
}

/**
 * Judges one batch run. Batch-harness failures push one did-not-run issue PER
 * probe — every denial in the batch is unproven, and each issue keeps its
 * probe's label so the topology issue codes stay per-probe. `helperAddress` is
 * the helper's pinned `--ip`, named when Docker refused the start because
 * another container holds it.
 */
export function applyDenyProbeBatchResult(
  issues: string[],
  specs: readonly DenyProbeSpec[],
  result: CaptureResult,
  onBoundaryViolation?: () => void,
  helperAddress?: string,
  judging: Readonly<{ requireTimeout?: boolean }> = {},
): void {
  const batchFailure = (detail: string): void => failDenyProbeBatch(issues, specs, detail);
  if (result.status !== 0 || result.timedOut === true || result.signal !== undefined) {
    if (result.status === DOCKER_CLI_ERROR_STATUS && ADDRESS_IN_USE_PATTERN.test(result.stderr)) {
      batchFailure(addressInUseDiagnostic(helperAddress));
      return;
    }
    if (result.timedOut === true || result.signal !== undefined) {
      batchFailure(`deny probe batch did not finish (${result.timedOut === true ? "timed out" : `killed by ${result.signal}`})`);
      return;
    }
    const diagnostic = `${result.stderr}\n${result.stdout}`;
    batchFailure(compactDiagnostic(diagnostic) || `deny probe batch exited ${result.status}`);
    return;
  }
  if (Buffer.byteLength(result.stdout) > DENY_PROBE_OUTPUT_MAX_BYTES) {
    batchFailure("deny probe batch output exceeded its bound");
    return;
  }
  const records = result.stdout.split(/\r?\n/u).filter((line) => line.trim() !== "");
  if (records.length !== specs.length) {
    batchFailure(`deny probe batch printed ${records.length} of ${specs.length} records`);
    return;
  }
  const outcomes: number[] = [];
  for (let index = 0; index < records.length; index += 1) {
    const match = DENY_PROBE_RECORD_PATTERN.exec(records[index]);
    if (!match || Number(match[1]) !== index) {
      batchFailure(`deny probe record ${index} is missing or garbled`);
      return;
    }
    outcomes.push(Number(match[2]));
  }
  outcomes.forEach((exit, index) => {
    const label = specs[index].label;
    if (judging.requireTimeout === true) {
      judgeDroppedProbeExit(issues, label, exit, onBoundaryViolation);
      return;
    }
    if (exit === 0) {
      onBoundaryViolation?.();
      issues.push(`${label} unexpectedly succeeded`);
    } else if (exit === 126 || exit === 127) {
      issues.push(`${label} denial probe could not run (exit ${exit})`);
    }
  });
}
