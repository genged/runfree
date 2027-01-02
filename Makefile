SHELL := /bin/bash

.PHONY: help test test-all test-release test-static test-unit test-unit-isolated test-property-soak test-mutation test-templates test-cli-e2e test-cli-e2e-live test-runtime test-runtime-core test-runtime-changed test-runtime-changed-plan test-runtime-stress reclaim-runtime-sandbox reclaim-runtime-sandbox-apply test-watch test-vm-crates test-runtime-vm test-runtime-vm-mac test-runtime-vm-mac-all vm-host-linux vm-test-image-darwin-arm64 bench-vm vm-parts vm-parts-reproducible vm-parts-clean vm-parts-darwin-arm64 vm-parts-darwin-arm64-reproducible test-vm-arm64-guest test-git test-git-build git-bins-add git-bins-pin

help:
	@printf '%s\n' \
		'Everyday:' \
		'  make test                 Static checks + unit tests' \
		'  make test-runtime-changed Only the live files a change can affect; the first run records every file (add -plan to only print the choice)' \
		'  make test-live-<name>     One live test file: tests/runtime/live/<name>.live.test.ts' \
		'  make test-runtime-core    Per-change live gate for security-related changes: trust-boundary proofs only (tests/runtime/live/tiers.ts)' \
		'  make test-runtime         Release gate: the whole live suite. Up to 4 files at a time, fewer when Docker has little memory' \
		'  make test-all             All static, unit, template, live runtime, and packaged offline/live tests' \
		'' \
		'Live targets take TEST_RUNTIME_BACKEND (default docker-engine on Linux, else docker-desktop), TEST_RUNTIME_WORKERS (files at a time), and TEST_RUNTIME_TIMINGS=1 (print how long each timed step took).' \
		'' \
		'Specialist:' \
		'  make test-static          Syntax/config checks only' \
		'  make test-unit            All unit tests' \
		'  make test-unit-isolated   All unit tests, each file with its own module cache (as CI runs them)' \
		'  make test-watch           Vitest watch mode' \
		'  make test-release         Pre-tag gate: the Test workflow'"'"'s checks a release commit must pass (Docker CLI and Bun)' \
		'  make test-templates       Docker Compose template validation' \
		'  make test-cli-e2e         Build dist/runfree and run packaged CLI scenarios' \
		'  make test-cli-e2e-live    Build dist/runfree and run its real-Docker lifecycle scenario' \
		'  make test-runtime-stress  The live scale proofs at full size: launches beside 10 and 24 held peers, 24 sessions across a proxy replacement (by hand)' \
		'  make test-property-soak   Path, GraphQL, MCP, and .mcp.json property tests at 100000 cases each (by hand; up to ~15 min)' \
		'  make test-mutation        Stryker mutation run over the terminal-session, approval, and classifier modules (by hand; report under local/mutation)' \
		'  make reclaim-runtime-sandbox  List Docker resources left by kept live runs' \
		'  make reclaim-runtime-sandbox-apply  Remove what reclaim-runtime-sandbox lists' \
		'  make test-vm-crates       VM runtime Rust crates: cargo fmt --check, clippy -D warnings, cargo test --locked (runs rfconfine for real)' \
		'  make vm-parts             Build the VM parts the release ships (pinned, Docker) into dist/vm-parts and compile their manifest in' \
		'  make vm-parts-reproducible  vm-parts twice (second --no-cache); fails unless every part is byte-identical' \
		'  make vm-parts-clean       Put back the committed (empty) parts manifest and remove dist/vm-parts and dist/vm-parts-darwin-arm64' \
		'  make vm-parts-darwin-arm64  Build the darwin-arm64 guest parts (macOS phase M) into dist/vm-parts-darwin-arm64; no manifest module' \
		'  make vm-parts-darwin-arm64-reproducible  vm-parts-darwin-arm64 twice (second --no-cache); fails unless byte-identical' \
		'  make test-vm-arm64-guest  Boot the darwin-arm64 guest parts under qemu-system-aarch64 (TCG; guest-image evidence only, never macOS evidence)' \
		'  make test-runtime-vm      VM live suite (tests/runtime/vm): runs vm-parts, then boots real agent VMs; needs KVM (no TCG yet)' \
		'  make vm-test-image-darwin-arm64  The agent test image of the macOS VM suite (with the arm64 guest test tools) into dist/vm-test-darwin-arm64; needs Docker' \
		'  make test-runtime-vm-mac  macOS VM suite (tests/runtime/vm/mac) on an Apple Silicon Mac; needs RUNFREE_VM_PARTS_DIR, RUNFREE_VM_TEST_IMAGE and RUNFREE_VM_MAC_RUNFREE' \
		'  make test-runtime-vm-mac-all  test-runtime-vm-mac from scratch on an Apple Silicon Mac: builds the parts, helpers and test image, sets the inputs, runs the suite, then vm-parts-clean (VM_FILE=<file>)' \
		'  make bench-vm             VM measurements (tests/runtime/vm/bench): the numbers behind the VM runtime limits (by hand; needs KVM and Docker; BENCH_FILE=<file>, BENCH_IDLE_EXIT=1)' \
		'  make test-git             Git-dependent tests on every pinned Git (GIT=<version> one lane, GIT_TEST=<file> one file)' \
		'  make test-git-build GIT=<version>  Build one pinned Git from source into the cache (needs cc and libcurl dev files)' \
		'  make git-bins-add GIT=<version> [REPLACE=<version>]  Lock a new pinned Git from its signed kernel.org tarball' \
		'  make git-bins-pin         Record the digests of the published test Git binaries in the lock file'

test: test-static test-unit

# The pre-tag release gate: what the Test workflow runs on the pushed release
# commit. The release lane runs the same checks in CI; this catches a failure
# before the tag exists instead of after it is pushed. Asset freshness is left out: the release regenerates and commits the assets
# itself. No live runtime; that stays in test-all.
test-release: test-static test-unit test-templates test-cli-e2e

# The backend the live runtime suite runs on, also when folded into test-all:
# docker-engine (native Docker Engine) on Linux, docker-desktop elsewhere. On
# Linux with Docker Desktop, set TEST_RUNTIME_BACKEND=docker-desktop. OrbStack
# is not tested or supported.
TEST_RUNTIME_BACKEND ?= $(if $(filter Linux,$(shell uname -s)),docker-engine,docker-desktop)

# test-runtime runs the entire runtime-live project (every *.live.test.ts,
# admission tranches included), so it is the whole live gate on its own.
test-all: test test-templates test-runtime test-cli-e2e test-cli-e2e-live

test-static:
	@# Every tracked script, discovered rather than listed: a hand-maintained
	@# list silently stops covering whatever was added after it. `bash -n a b`
	@# parses only `a` and turns the rest into positional parameters, so each
	@# file also needs its own invocation. The empty check keeps a failed
	@# discovery from passing as "nothing to check".
	@scripts="$$(git ls-files -- '*.sh' bunw)"; \
	test -n "$$scripts" || { echo 'test-static: found no tracked shell scripts; the syntax gate would pass vacuously' >&2; exit 1; }; \
	for script in $$scripts; do \
		echo "syntax: $$script"; \
		case "$$(head -n 1 "$$script")" in \
			*bash) bash -n "$$script" || exit 1 ;; \
			*) sh -n "$$script" && bash -n "$$script" || exit 1 ;; \
		esac; \
	done
	@scripts="$$(git ls-files -- '*.cjs' '*.mjs')"; \
	test -n "$$scripts" || { echo 'test-static: found no tracked standalone Node scripts; the parse gate would pass vacuously' >&2; exit 1; }; \
	for script in $$scripts; do echo "parse: $$script"; node --check "$$script" || exit 1; done
	pnpm exec tsx scripts/check-test-inventory.ts
	@# Generation-family terminology gate (output contract D8): user-visible
	@# strings and public docs name the family, never a bare "generation".
	pnpm exec tsx scripts/check-terminology.ts
	@# Docker argv ownership gate (todo 83 Phase 2): docker command lines are
	@# built only in runtime/docker-client.ts and the sealed session commands.
	pnpm exec tsx scripts/check-docker-argv.ts
	@# Import direction gate: the CLI's layers import downward only. Known
	@# upward imports are listed and may only shrink.
	pnpm exec tsx scripts/check-import-direction.ts
	@# Public-documentation gate: every relative link and heading anchor must
	@# resolve in a clone that has no local/ records.
	pnpm exec tsx scripts/check-public-docs.ts
	@# Architecture-level gate: architecture.md explains ideas; source paths,
	@# code names, environment variables, and exact limits belong elsewhere.
	pnpm exec tsx scripts/check-architecture-doc.ts
	@# Security-rules gate: every Enforced: line names code that exists, and a
	@# new rule cannot ship without one.
	pnpm exec tsx scripts/check-security-rules.ts
	@# Agent-instruction gate: AGENTS.md and skills point only at tracked paths,
	@# real make targets and pnpm scripts; Claude sees every shared skill.
	pnpm exec tsx scripts/check-agent-pointers.ts
	@# Published release notes are fixed. No-ops in a checkout without release
	@# tags, and says so rather than reporting a pass.
	pnpm exec tsx scripts/check-release-notes-frozen.ts
	@if rg -n --glob '!**/container-inventory.ts' --glob '!**/*.test.ts' -- 'label=com\.docker\.compose\.' packages/cli/src; then \
		echo 'Compose-label enumeration filters must go through runtime/container-inventory.ts; a hand-written filter silently selects the wrong container set' >&2; \
		exit 1; \
	fi
	@# `$$` is make's escape for one literal `$`, so rg receives the regex
	@# `label=(\$\{PROJECT_ID_LABEL\}|io\.runfree\.project-id)=` — both branches
	@# are mutation-verified to catch a planted filter (constant and spelled-out).
	@if rg -n --glob '!**/container-inventory.ts' --glob '!**/images.ts' --glob '!**/*.test.ts' -- 'label=(\$$\{PROJECT_ID_LABEL\}|io\.runfree\.project-id)=' packages/cli/src; then \
		echo 'project-id label filters must go through runtime/container-inventory.ts (images.ts keeps its image-scope filters)' >&2; \
		exit 1; \
	fi
	pnpm check
	pnpm typecheck
	jq empty package.json packages/proxy/package.json packages/cli/templates/network-policy.json packages/agent-runtime/runtime-inputs.lock.json

# The live and packaged-E2E projects exist whenever their variables are set, and
# a variable given on the make command line reaches every recipe's environment:
# `make test-all TEST_RUNTIME_BACKEND=...` would otherwise run the whole live
# suite here and again in test-runtime. Their own targets run them.
test-unit:
	env -u TEST_RUNTIME_BACKEND -u RUNFREE_E2E_ARTIFACT -u RUNFREE_E2E_DOCKER_HOST pnpm test

# The unit suite with a module cache of its own for every test file, as CI
# runs it (vitest.config.ts, RUNFREE_TEST_ISOLATE). Slower; it catches a file
# that passes only because an earlier file left something loaded.
test-unit-isolated:
	env -u TEST_RUNTIME_BACKEND -u RUNFREE_E2E_ARTIFACT -u RUNFREE_E2E_DOCKER_HOST RUNFREE_TEST_ISOLATE=1 pnpm test

# The soak campaign: the agent-controlled-input properties at a high case
# count, run by hand before a release that changes those classifiers. Not part
# of any other target. RUNFREE_PROP_RUNS=<n> overrides the count; the long
# per-test timeout exists only so a slow healthy run is not reported as a
# failure (a broken property still fails at its first counterexample).
RUNFREE_PROP_SOAK_RUNS ?= 100000
test-mutation:
	pnpm exec stryker run

test-property-soak:
	RUNFREE_PROP_RUNS=$${RUNFREE_PROP_RUNS:-$(RUNFREE_PROP_SOAK_RUNS)} pnpm exec vitest run --testTimeout=1800000 packages/proxy/src/policy.property.test.ts packages/proxy/src/graphql-classify.property.test.ts packages/proxy/src/mcp-classify.property.test.ts packages/cli/src/runtime/mcp-project-config.property.test.ts

test-templates:
	pnpm build:runtime
	pnpm exec tsx scripts/validate-runtime-compose.ts

.PHONY: test-cli-e2e-build

# Share one fresh artifact per make invocation, including standalone E2E runs.
# Phony so an existing binary never substitutes for building the current tree.
test-cli-e2e-build:
	pnpm run build:bin

test-cli-e2e: test-cli-e2e-build
	RUNFREE_E2E_ARTIFACT="$(CURDIR)/dist/runfree" scripts/run-cli-e2e.sh --no-build

test-cli-e2e-live: test-cli-e2e-build
	RUNFREE_E2E_ARTIFACT="$(CURDIR)/dist/runfree" TEST_RUNTIME_BACKEND=$(TEST_RUNTIME_BACKEND) scripts/run-cli-e2e.sh --no-build --live

# The live runtime security proof: the whole runtime-live project — every
# *.live.test.ts, session-admission tranches included. Replaces the retired
# tests/runtime/sandbox.sh (which was pre-flip: it exec'd into the removed shared
# `agent` service). Each describe block provisions and destroys its own runtime.
# Use `make test-live-<name>` to iterate on one file.
#
# Files run up to four at a time: each concurrent runtime is a proxy and its
# sessions, about 0.65 GiB, so the default drops to what the Docker daemon's
# memory holds (tests/runtime/live/workers.ts). More files at once overload
# Docker before memory runs out (see vitest.config.ts). On a host loaded by
# other work, or one
# already swapping, run
# `make test-runtime TEST_RUNTIME_WORKERS=1` for the one-at-a-time behaviour
# every live measurement before 2026-09-21 was taken under.
test-runtime:
	TEST_RUNTIME_BACKEND=$(TEST_RUNTIME_BACKEND) pnpm exec vitest run --project runtime-live

# The live suite in two tiers (tests/runtime/live/tiers.ts). Core proves the
# trust boundary and runs for every runtime, proxy, firewall, network, or
# credential change. Extended proves
# availability, recovery, and optional features. `test-runtime` runs both and
# is the release gate. A live file not listed as core is extended.
test-runtime-core:
	TEST_RUNTIME_BACKEND=$(TEST_RUNTIME_BACKEND) TEST_RUNTIME_TIER=core pnpm exec vitest run --project runtime-live

# For daily work: the live files a change can affect, worked out from what each
# file ran when it last passed (scripts/live-impact.ts). The first run records
# every file. It uses a build with recording added, so it never replaces
# `test-runtime-core` or `test-runtime`. `test-runtime-changed-plan` prints the
# choice with its reasons and runs nothing.
test-runtime-changed:
	TEST_RUNTIME_BACKEND=$(TEST_RUNTIME_BACKEND) pnpm exec tsx scripts/live-impact.ts

test-runtime-changed-plan:
	@TEST_RUNTIME_BACKEND=$(TEST_RUNTIME_BACKEND) pnpm exec tsx scripts/live-impact.ts --plan

# One live file by name: `make test-live-audit-mode` runs
# tests/runtime/live/audit-mode.live.test.ts. A name with no file fails and
# lists the names that exist.
test-live-%:
	@test -f "tests/runtime/live/$*.live.test.ts" || { \
		echo "test-live: no live test file named '$*'. Names:" >&2; \
		ls tests/runtime/live/*.live.test.ts | sed -e 's|.*/|  |' -e 's|\.live\.test\.ts$$||' >&2; \
		exit 1; }
	TEST_RUNTIME_BACKEND=$(TEST_RUNTIME_BACKEND) pnpm exec vitest run --project runtime-live "tests/runtime/live/$*.live.test.ts"

# The live scale proofs at full size, run by hand. The gate runs the replacement
# case with a few sessions and skips peer scaling: they prove the same per-launch and
# per-session properties; these sizes measure how they hold at scale. The peer
# count stays capped by Docker's memory.
test-runtime-stress:
	TEST_RUNTIME_BACKEND=$(TEST_RUNTIME_BACKEND) LAUNCH_PEER_FULL_SCALE=1 RUNFREE_LIVE_REPLACEMENT_SESSIONS=24 TEST_RUNTIME_TIER=extended pnpm exec vitest run --project runtime-live launch-latency-peers session-independence-1

reclaim-runtime-sandbox:
	tests/runtime/reclaim-sandbox-runtimes.sh

reclaim-runtime-sandbox-apply:
	tests/runtime/reclaim-sandbox-runtimes.sh --apply

# The VM runtime's Rust crates (one Cargo workspace, one Cargo.lock). The
# rfconfine tests run the real binary, so they need user namespaces and
# Landlock ABI 6 on this host. Not part of `pnpm test`.
VM_CRATES := packages/vm-runtime/crates
CARGO ?= $(shell command -v cargo 2>/dev/null || echo $(HOME)/.cargo/bin/cargo)
test-vm-crates:
	cd $(VM_CRATES) && $(CARGO) fmt --all --check
	cd $(VM_CRATES) && $(CARGO) clippy --locked --all-targets -- -D warnings
	cd $(VM_CRATES) && $(CARGO) test --locked

# VM parts (VM runtime spec VM-AST-2, VM-AST-5, D22): the same pinned build
# the release job runs, never run by runfree itself. Writes
# dist/vm-parts/libexec/runfree/<version>/ and regenerates
# packages/cli/src/vm/parts-manifest.generated.ts from it, so a binary built
# afterwards (`pnpm build:bin`) trusts exactly these parts; it finds them when
# it sits at dist/vm-parts/bin/runfree. Do not commit the regenerated module:
# `make vm-parts-clean` puts back the committed one. Needs Docker; downloads
# the pinned debs into dist/vm-parts-cache once.
vm-parts:
	pnpm exec tsx scripts/build-vm-parts.ts

# Release check (plan WP1.3): two builds, the second with --no-cache, must give
# byte-identical parts. Too slow for `pnpm test`.
vm-parts-reproducible:
	pnpm exec tsx scripts/build-vm-parts.ts --reproducible

vm-parts-clean:
	pnpm exec tsx scripts/vm-parts-manifest.ts module-empty
	rm -rf dist/vm-parts dist/vm-parts-darwin-arm64

# The darwin-arm64 guest parts (VM runtime plan phase M; spec §18, D22): the
# Ubuntu arm64 kernel as the uncompressed Image Virtualization.framework
# boots, the agent and converter initramfs with aarch64 busybox and
# vsockbridge, and the arm64 proxy image (the proxy cross-compiled with
# `--target=bun-linux-arm64` against the pinned Bun linux-aarch64 runtime),
# from `vm.darwinArm64` in the lock, on the same pinned amd64 builder (no
# emulation), plus the proxy binary's label in dist/vm-parts-darwin-arm64/proxy-build.
# Never writes the compiled-in manifest module: the Mac-built helper
# (rf-vz, also the lock helper) is not made here; on a Mac,
# `pnpm exec tsx scripts/vm-parts-darwin-host.ts add-helpers <folder> <version>`
# adds it (the release lane's vm-parts-darwin-host job).
vm-parts-darwin-arm64:
	pnpm exec tsx scripts/build-vm-parts.ts --target darwin-arm64

vm-parts-darwin-arm64-reproducible:
	pnpm exec tsx scripts/build-vm-parts.ts --target darwin-arm64 --reproducible

# Boots those parts under qemu-system-aarch64 (the official Ubuntu
# qemu-system-arm package) with TCG and devices close to the framework's:
# kernel lock line, the mux over the two named ports, exec in an aarch64
# guest, and the arm64 proxy image to vm-entry's control `hello`. Evidence
# for the guest image only: not macOS, framework, App Sandbox or speed
# evidence. Opt-in; never part of a gate.
test-vm-arm64-guest: vm-parts-darwin-arm64
	pnpm exec tsx scripts/arm64-guest-boot.ts

# The VM live suite (VM runtime spec VM-T-4; plan WP1.6): boots real agent
# VMs from the parts `make vm-parts` builds (and compiles in), with the
# rfconfine probe and the hostile-guest tool from the crates' examples. KVM
# only: TCG is out of the first VM release (D27), so there is no TCG target.
# The CLI-level tests (tests/runtime/vm/cli-*.vm.test.ts, plan WP6.6) run
# dist/runfree, built here after vm-parts so it carries those parts' manifest.
# Like vm-parts, it leaves the regenerated parts manifest in place;
# `make vm-parts-clean` puts back the committed one.
# vm-host-linux comes first so a non-Linux host stops before the parts build
# (the examples are Linux-only and fail to compile anywhere else).
vm-host-linux:
	@[ "$$(uname -s)" = Linux ] || { echo "this target needs Linux with KVM; on an Apple Silicon Mac run make test-runtime-vm-mac-all" >&2; exit 2; }

test-runtime-vm: vm-host-linux vm-parts
	cd $(VM_CRATES) && $(CARGO) build --locked --examples
	pnpm run build:bin
	pnpm exec vitest run --project runtime-vm

# The macOS half of the VM live suite (plan phase M, M1): on an Apple Silicon
# Mac the runtime-vm project runs tests/runtime/vm/mac/*.vm-mac.test.ts and
# the CLI-level files both hosts share, tests/runtime/vm/cli-*.vm.test.ts
# (vitest.config.ts); tests/runtime/vm/mac/coverage.ts names why each other
# Linux file waits. It takes
#   RUNFREE_VM_PARTS_DIR   a complete darwin-arm64 parts folder
#                          (<dir>/libexec/runfree/<version>): `make
#                          vm-parts-darwin-arm64`, then
#                          `pnpm exec tsx scripts/vm-parts-darwin-host.ts
#                          add-helpers <dir> <version>` on the Mac
#   RUNFREE_VM_PROXY_BUILD that parts build's proxy label
#                          (dist/vm-parts-darwin-arm64/proxy-build)
#   RUNFREE_VM_TEST_IMAGE  `make vm-test-image-darwin-arm64`
#   RUNFREE_VM_MAC_RUNFREE optional: another darwin-arm64 runfree binary for
#                          the dialer tests (`runfree runtime dialer`);
#                          default dist/runfree
# As test-runtime-vm does on Linux, it writes the parts manifest of that
# folder and builds dist/runfree with it (the CLI-level files run that
# binary; they also need Docker for the project image); `make vm-parts-clean`
# puts back the committed manifest. It sets the macOS VM launcher's developer
# gate (RUNFREE_VZ_SPIKE=1). VM_FILE=<file> runs one file.
test-runtime-vm-mac:
	@[ "$$(uname -s)/$$(uname -m)" = Darwin/arm64 ] || { echo "test-runtime-vm-mac runs on an Apple Silicon Mac; on Linux run make test-runtime-vm" >&2; exit 2; }
	@[ -d "$${RUNFREE_VM_PARTS_DIR:-}" ] || { echo "set RUNFREE_VM_PARTS_DIR to a complete darwin-arm64 parts folder (<dir>/libexec/runfree/<version>)" >&2; exit 2; }
	@[ -n "$${RUNFREE_VM_PROXY_BUILD:-}" ] || { echo "set RUNFREE_VM_PROXY_BUILD to the parts build's proxy label (the content of dist/vm-parts-darwin-arm64/proxy-build)" >&2; exit 2; }
	@[ -f "$${RUNFREE_VM_TEST_IMAGE:-}" ] || { echo "set RUNFREE_VM_TEST_IMAGE to the image make vm-test-image-darwin-arm64 made" >&2; exit 2; }
	pnpm exec tsx scripts/vm-parts-manifest.ts module "$${RUNFREE_VM_PARTS_DIR}" "$$(basename "$${RUNFREE_VM_PARTS_DIR}")" darwin-arm64 --proxy-build "$${RUNFREE_VM_PROXY_BUILD}"
	pnpm run build:bin
	RUNFREE_VZ_SPIKE=1 RUNFREE_VM_MAC_RUNFREE="$${RUNFREE_VM_MAC_RUNFREE:-$(CURDIR)/dist/runfree}" pnpm exec vitest run --project runtime-vm $(VM_FILE)

# test-runtime-vm-mac from scratch: rebuilds the darwin-arm64 parts (a fresh
# folder, since add-helpers never replaces a part), adds the Mac helpers,
# builds the test image, runs the suite with the three inputs set, then
# puts back the committed parts manifest even when the suite fails.
# VM_FILE=<file> runs one file.
test-runtime-vm-mac-all:
	@[ "$$(uname -s)/$$(uname -m)" = Darwin/arm64 ] || { echo "test-runtime-vm-mac-all runs on an Apple Silicon Mac; on Linux run make test-runtime-vm" >&2; exit 2; }
	$(MAKE) vm-parts-darwin-arm64
	V="$$(node -p 'require("./package.json").version')" \
	&& P="$(CURDIR)/dist/vm-parts-darwin-arm64/libexec/runfree/$$V" \
	&& pnpm exec tsx scripts/vm-parts-darwin-host.ts add-helpers "$$P" "$$V" \
	&& $(MAKE) vm-test-image-darwin-arm64 \
	&& { status=0; RUNFREE_VM_PARTS_DIR="$$P" \
	  RUNFREE_VM_PROXY_BUILD="$$(cat dist/vm-parts-darwin-arm64/proxy-build)" \
	  RUNFREE_VM_TEST_IMAGE="$(CURDIR)/dist/vm-test-darwin-arm64/agent-test.ext4" \
	  $(MAKE) test-runtime-vm-mac VM_FILE="$(VM_FILE)" || status=$$?; \
	  $(MAKE) vm-parts-clean; exit $$status; }

# The agent test image of the macOS VM suite, on either host: the Linux
# suite's image with the guest test tools built for arm64, made in the parts
# Dockerfile (macOS has no mkfs.ext4; scripts/vm-test-image.ts). Test-only,
# never a part. Needs Docker.
vm-test-image-darwin-arm64:
	pnpm exec tsx scripts/vm-test-image.ts dist/vm-test-darwin-arm64/agent-test.ext4

# The VM measurement benches (VM runtime plan WP7.3; spec D18, O2, O3): the
# numbers behind the proposed limits (proxy VM memory for large bodies,
# boot-to-ready, dialer and host-service caps, mux throughput, agent VM
# memory with the real agents, today's Docker memory, start time, idle exit).
# Same prerequisites as test-runtime-vm, plus Docker for the agent image and
# the Docker-backend comparison. Results: stdout and
# local/bench/vm-measurements.jsonl. By hand, on a quiet host; never a gate.
# BENCH_FILE=<file> runs one bench; BENCH_IDLE_EXIT=1 also waits out the
# 10-minute idle exit (VM-PD-5).
bench-vm: vm-host-linux vm-parts
	cd $(VM_CRATES) && $(CARGO) build --locked --examples
	pnpm run build:bin
	pnpm exec vitest run --project bench-vm $(BENCH_FILE)

test-watch:
	pnpm run test:watch

# The Git-dependent test files (tests/git-matrix/files.txt) on every Git in
# tests/git-matrix/git-bins.lock.json. Plain `pnpm test` already runs the whole
# suite on the default pinned Git; this adds the older versions. See
# CONTRIBUTING.md "Pinned Git".
test-git:
	pnpm exec tsx scripts/test-git.ts $(if $(GIT),--git $(GIT)) $(if $(GIT_TEST),--file $(GIT_TEST))

test-git-build:
	@test -n "$(GIT)" || { echo 'usage: make test-git-build GIT=<version>' >&2; exit 2; }
	pnpm exec tsx scripts/build-git.ts $(GIT) --install

# Lock-file upkeep for the pinned Git versions; see CONTRIBUTING.md "Pinned Git".
git-bins-add:
	@test -n "$(GIT)" || { echo 'usage: make git-bins-add GIT=<version> [REPLACE=<version>]' >&2; exit 2; }
	pnpm exec tsx scripts/git-bins-update.ts add $(GIT) $(if $(REPLACE),--replace $(REPLACE))

git-bins-pin:
	pnpm exec tsx scripts/git-bins-update.ts pin
