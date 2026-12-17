// What the macOS VM suite (`make test-runtime-vm-mac`; plan phase M, M1)
// runs in place of each Linux VM live file, and why the rest waits.
//
// On a Mac the runtime-vm project runs tests/runtime/vm/mac/*.vm-mac.test.ts
// instead of tests/runtime/vm/*.vm.test.ts (vitest.config.ts). Every Linux
// file is named here: SAME_FILE_ON_MAC names the files the Mac runs as they
// are (one file for both hosts); PORTED_ON_MAC names the Mac file that runs a
// file's assertions through rf-vz; every other file has the reason it does not run
// on a Mac (a Linux-only proof, or the M1 piece it waits for).
// skipped-on-mac.vm-mac.test.ts prints each one that is not ported as a
// skipped test, and coverage.test.ts (in `pnpm test`) fails when a Linux file
// is added or removed without this table following.

/** The Mac file that covers the macOS half of the agent VM launch. */
export const MAC_AGENT_VM_FILE = "tests/runtime/vm/mac/agent-vm.vm-mac.test.ts";
/** The Mac file that covers the dialer under its macOS confinement (sandbox-exec, D41). */
export const MAC_DIALER_FILE = "tests/runtime/vm/mac/dialer-seatbelt.vm-mac.test.ts";
/** The Mac file that covers the image converter VM (rf-vz; the guest formats its disk). */
export const MAC_CONVERT_FILE = "tests/runtime/vm/mac/convert.vm-mac.test.ts";

/** Linux VM live file → the Mac file that runs its assertions through rf-vz (MacVmFixture). */
export const PORTED_ON_MAC: Readonly<Record<string, string>> = Object.freeze({
  "tests/runtime/vm/agent-egress.vm.test.ts": "tests/runtime/vm/mac/agent-egress.vm-mac.test.ts",
  "tests/runtime/vm/claude-json.vm.test.ts": "tests/runtime/vm/mac/claude-json.vm-mac.test.ts",
  "tests/runtime/vm/daemon.vm.test.ts": "tests/runtime/vm/mac/daemon.vm-mac.test.ts",
  "tests/runtime/vm/egress.vm.test.ts": "tests/runtime/vm/mac/egress.vm-mac.test.ts",
  "tests/runtime/vm/exec.vm.test.ts": "tests/runtime/vm/mac/exec.vm-mac.test.ts",
  "tests/runtime/vm/host-services.vm.test.ts": "tests/runtime/vm/mac/host-services.vm-mac.test.ts",
  "tests/runtime/vm/ingress.vm.test.ts": "tests/runtime/vm/mac/ingress.vm-mac.test.ts",
  "tests/runtime/vm/initrd.vm.test.ts": "tests/runtime/vm/mac/initrd.vm-mac.test.ts",
  "tests/runtime/vm/lifecycle.vm.test.ts": "tests/runtime/vm/mac/lifecycle.vm-mac.test.ts",
  "tests/runtime/vm/proxy-image.vm.test.ts": "tests/runtime/vm/mac/proxy-image.vm-mac.test.ts",
  "tests/runtime/vm/proxy-vm.vm.test.ts": "tests/runtime/vm/mac/proxy-vm.vm-mac.test.ts",
  "tests/runtime/vm/session-env.vm.test.ts": "tests/runtime/vm/mac/session-env.vm-mac.test.ts",
  "tests/runtime/vm/sessions.vm.test.ts": "tests/runtime/vm/mac/sessions.vm-mac.test.ts",
});

/**
 * Linux VM live files the Mac runs unchanged (vitest.config.ts `vmBothHostsTests`): the
 * CLI-level files, whose every step is a `runfree` command (cli-live.ts and fixture.ts
 * hold the few host differences: process lookup, the terminal, the parts folder), and the
 * files that boot VMs through host-fixture.ts (QEMU on Linux, rf-vz on macOS).
 */
export const SAME_FILE_ON_MAC: readonly string[] = Object.freeze([
  "tests/runtime/vm/cli-approvals.vm.test.ts",
  "tests/runtime/vm/cli-commands.vm.test.ts",
  "tests/runtime/vm/cli-host-service.vm.test.ts",
  "tests/runtime/vm/cli-upgrade.vm.test.ts",
  "tests/runtime/vm/mux.vm.test.ts",
]);

const LIVE_PROJECT_MAC = "through MacLiveProject (mac-live-project.ts: the darwin-arm64 parts, the proxy VM through rf-vz, the dialer harness under its Seatbelt profile, D41)";
const CLI_LIVE =
  "the same file runs on macOS (SAME_FILE_ON_MAC): the compiled CLI (dist/runfree, built by make test-runtime-vm-mac against the darwin parts manifest) with RUNFREE_BACKEND=vm and the launcher's developer gate";
const X86_TOOLS = "the darwin test image (make vm-test-image-darwin-arm64) carries guest_mux_open and guest_bridge_kill built for arm64 since 2026-12-03; this file's port to them is owed (M1)";

/** Linux VM live file → why it does not run on a Mac (or which Mac file covers it). */
export const LINUX_VM_FILES_ON_MAC: Readonly<Record<string, string>> = Object.freeze({
  "tests/runtime/vm/agent-egress.vm.test.ts": `ported: ${PORTED_ON_MAC["tests/runtime/vm/agent-egress.vm.test.ts"]} (the real-image and D37 describes ${LIVE_PROJECT_MAC}, with the converter and agent VMs through rf-vz; they reach the internet and Docker, so they run only with RUNFREE_VM_MAC_REAL=1; SEC-1 needs the guest_mux_open tool: ${X86_TOOLS})`,
  "tests/runtime/vm/agent-vm.vm.test.ts": `its checks are QEMU's (argv, netns proof of QEMU and virtiofsd under rfconfine); the macOS launch, attach, exec and teardown run in ${MAC_AGENT_VM_FILE}`,
  "tests/runtime/vm/bridge-crash.vm.test.ts": `kills the guest bridge with the guest_bridge_kill tool and checks the QMP port events (VM-MX-10); macOS has no QMP, and ${X86_TOOLS}`,
  "tests/runtime/vm/claude-json.vm.test.ts": `ported: ${PORTED_ON_MAC["tests/runtime/vm/claude-json.vm.test.ts"]}`,
  "tests/runtime/vm/cli-approvals.vm.test.ts": CLI_LIVE,
  "tests/runtime/vm/cli-commands.vm.test.ts": CLI_LIVE,
  "tests/runtime/vm/cli-host-service.vm.test.ts": CLI_LIVE,
  "tests/runtime/vm/cli-upgrade.vm.test.ts": CLI_LIVE,
  "tests/runtime/vm/confine.vm.test.ts": "Linux-only proofs: rfconfine (Landlock, seccomp, empty network namespace) around QEMU and virtiofsd; on macOS rf-vz runs unsandboxed (O9) and has no network or vsock option",
  "tests/runtime/vm/convert.vm.test.ts": `its conversions run through Docker and QEMU under rfconfine with the host's mkfs.ext4; on macOS the converter VM boots through rf-vz and formats its own disk (rf.format=1), checked in ${MAC_CONVERT_FILE}; the Docker-export half comes with the cli-* port`,
  "tests/runtime/vm/daemon.vm.test.ts": `ported: ${PORTED_ON_MAC["tests/runtime/vm/daemon.vm.test.ts"]} (VM-PD-7 under rf-vz lock with the lsof holder check; VM-PD-8 and VM-PX-8 ${LIVE_PROJECT_MAC})`,
  "tests/runtime/vm/dialer.vm.test.ts": `its checks are rfconfine's (--net host, namespaces, Landlock); the dialer under sandbox-exec and its Seatbelt profile's refusals run in ${MAC_DIALER_FILE}`,
  "tests/runtime/vm/egress.vm.test.ts": `ported: ${PORTED_ON_MAC["tests/runtime/vm/egress.vm.test.ts"]} (${LIVE_PROJECT_MAC}; the test upstream on 127.0.0.1:443)`,
  "tests/runtime/vm/exec.vm.test.ts": `ported: ${PORTED_ON_MAC["tests/runtime/vm/exec.vm.test.ts"]}`,
  "tests/runtime/vm/host-services.vm.test.ts": `ported: ${PORTED_ON_MAC["tests/runtime/vm/host-services.vm.test.ts"]} (${LIVE_PROJECT_MAC})`,
  "tests/runtime/vm/ingress.vm.test.ts": `ported: ${PORTED_ON_MAC["tests/runtime/vm/ingress.vm.test.ts"]} (${LIVE_PROJECT_MAC}, real agent VMs through rf-vz on the darwin test image)`,
  "tests/runtime/vm/initrd.vm.test.ts": `ported: ${PORTED_ON_MAC["tests/runtime/vm/initrd.vm.test.ts"]} (the darwin-arm64 parts: Image, agent initramfs, rf-vz)`,
  "tests/runtime/vm/lifecycle.vm.test.ts": `ported: ${PORTED_ON_MAC["tests/runtime/vm/lifecycle.vm.test.ts"]} (${LIVE_PROJECT_MAC}; the helper scan is darwinProjectVmHelperPids, ps plus lsof on the framework's VM processes, and resident size ps rss; macOS reports no agent root-disk writes)`,
  "tests/runtime/vm/mux.vm.test.ts": "the same file runs on macOS (SAME_FILE_ON_MAC) through host-fixture.ts; the darwin test image carries the guest_mux_open tool built for arm64 (make vm-test-image-darwin-arm64)",
  "tests/runtime/vm/projectd.vm.test.ts":
    "starts projectd as its own process under rfconfine lock (Linux) and proves the /proc/locks holder; on macOS the lock helper is rf-vz lock, proved by the real-rf-vz tests in lock.test.ts and scripts/mac-spike.sh (M1-lock); a separate projectd process on the Mac needs the darwin runfree binary of the cli-* port",
  "tests/runtime/vm/proxy-image.vm.test.ts": `ported: ${PORTED_ON_MAC["tests/runtime/vm/proxy-image.vm.test.ts"]} (D2 against the parts build's proxy-build label instead of a Docker build on the Mac)`,
  "tests/runtime/vm/proxy-vm.vm.test.ts": `ported: ${PORTED_ON_MAC["tests/runtime/vm/proxy-vm.vm.test.ts"]} (without the S3 netns-proof negative: macOS has no netns proof)`,
  "tests/runtime/vm/root-disk.vm.test.ts": `checks QEMU's snapshot layer in rfconfine's --scratch; on macOS the session disk is an APFS clone, checked in ${MAC_AGENT_VM_FILE}`,
  "tests/runtime/vm/session-env.vm.test.ts": `ported: ${PORTED_ON_MAC["tests/runtime/vm/session-env.vm.test.ts"]}`,
  "tests/runtime/vm/session-run.vm.test.ts": `drives the session run through the QEMU agent launch with its netns proof and QMP, which macOS has not; the macOS agent launch and attach run in ${MAC_AGENT_VM_FILE}`,
  "tests/runtime/vm/sessions.vm.test.ts": `ported: ${PORTED_ON_MAC["tests/runtime/vm/sessions.vm.test.ts"]}`,
  "tests/runtime/vm/shares.vm.test.ts": `its checks are virtiofsd's under rfconfine (Landlock-bound shares); on macOS the framework's virtiofs serves the shares, and guest escapes from a share are checked in ${MAC_AGENT_VM_FILE}`,
});
