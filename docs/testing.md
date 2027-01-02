# Testing

Runfree separates tests by the boundary they prove.

| Layer | Command | Boundary | Main faults found |
| --- | --- | --- | --- |
| Unit and integration | `pnpm test` | TypeScript modules and the source-backed CLI shim | Logic, parsing, state transitions, and component wiring |
| Property soak | `make test-property-soak` | The path, GraphQL, MCP, and `.mcp.json` property tests at 100,000 cases each, run by hand | Rare agent-controlled inputs that 200 cases per change miss; run before a release that changes those classifiers. Not part of any other target |
| Crash-step model tests (in `pnpm test`) | `*.property.test.ts` files built on `tests/support/crash-steps.ts` | A lifecycle driver (session teardown, generation selection) interrupted after each publishing write, then every documented reclaim command run from that state | A refusal whose printed remedy cannot work, a wedge no command clears, two consumers reading one fact differently |
| Never-throws parser properties (in `pnpm test`) | `recovery-registry.property.test.ts` and siblings | Arbitrary JSON, raw bytes, and adversarial field values written where an agent writes, then the real reader | A parser that throws out of an inventory and hides the host's own evidence |
| Metamorphic classifier relations (in `pnpm test`) | The `M*` cases in the proxy `*.property.test.ts` files | One input and its rewrite in a part the classifier ignores (query, header, separators, batch order) | A decision that moves on an ignored part, which random generation rarely produces two inputs to show |
| Mutation (by hand) | `make test-mutation` | Stryker over the terminal-session marks, write-approval holds, and request classifiers, with their own tests (`stryker.config.mjs`) | Tests that pass without asserting; the report lands under `local/mutation/`. Not a gate: see [Mutation Testing](#mutation-testing) |
| Live runtime security (release gate) | `make test-runtime` | Source-backed CLI plus real Docker | Both tiers below |
| Live runtime core | `make test-runtime-core` | The trust-boundary subset of the layer above | Topology, capabilities, egress, CONNECT guard, request shape and write approval, inert policy edits and live revocation, managed-launch file safety, exact session admission, the pinned Claude and Pi `--session-id` contract on the built agent image, the `runfree` skill in the skill listings of Claude, Codex, and Pi, and two interrupted conversations resuming at the same time; run for every runtime, proxy, firewall, network, or credential change |
| Live runtime extended | Runs in `make test-runtime` | The rest of the live suite | Crash recovery, rolling upgrades and proxy replacement, renewal under load, session-entry ordering, helper cleanup, audit mode |
| Live git providers (gated, before a release) | `TEST_RUNTIME_GIT_PROVIDERS=github,gitlab` with `tests/runtime/live/git-https-provider.live.test.ts` | Source-backed CLI, real Docker, and a real GitHub and GitLab private repository | SSH remotes reaching the provider over HTTPS, injected git credentials, a clean anonymous failure, approved and denied pushes, and Git LFS batch classification; skipped unless the gate is set |
| Live runtime, one file | `make test-live-<name>` | One file of the live suite, `tests/runtime/live/<name>.live.test.ts` | What that file covers. `make test-live-runtime-topology` is a good quick check: fixture drift against the CLI, topology, capability floor, egress containment, and the CONNECT guard. A subset, not a substitute |
| Live runtime, affected files | `make test-runtime-changed` | The live files a change can affect, on a CLI build with recording added | The same faults as the files it runs, for daily work. Never a substitute for core or the release gate: see [Affected Live Tests](#affected-live-tests) |
| Live runtime stress | `make test-runtime-stress` | The live scale cases at full size, run by hand | Launches beside 10 and 24 held peers and 24 sessions across a proxy replacement. The gate carries a few sessions across a replacement and does not run the peer-scaling case, which measures cost. Not part of any other target |
| Packaged CLI end to end | `make test-cli-e2e` | The compiled `dist/runfree` executable | Compilation, embedded assets, entrypoint, first-run workflows, safe refusals, and filesystem compatibility |
| Packaged runtime end to end | `make test-cli-e2e-live` | The compiled executable plus real Docker | First startup, exact approvals, image build, managed session launch, reuse, and teardown |

`pnpm exec vitest run` runs a live tranche directly when the command selects
it, by `--project runtime-live` or by a `tests/runtime/live/` file path.
The live suite runs on two backends, named by `TEST_RUNTIME_BACKEND`:
`docker-desktop` (Docker Desktop) and `docker-engine` (native Docker Engine on
Linux). It defaults to `docker-engine` on Linux and `docker-desktop`
elsewhere, so it usually does not need to be set; with Docker Desktop on
Linux, set `TEST_RUNTIME_BACKEND=docker-desktop`. The admission tranches check
the label against the daemon's own identity and fail when they differ. Any
other value leaves the live projects unregistered. The packaged live lane
(`make test-cli-e2e-live`) accepts the same two labels. Bare `vitest run`
and `pnpm test` never select the live project. The live fixture and tranches spawn the
Bun-prebuilt CLI and runner bundles from `tests/support/prebuilt-entry.ts`, and
fall back to `tsx` when Bun is unavailable.

The CLI reuses Docker clients (see
[Reused Docker Clients](architecture.md#reused-docker-clients)). Unit tests use
a fake `docker` that answers one process per call, so the Vitest config sets
`RUNFREE_DOCKER_LINK=0` for them. `docker-link.test.ts` turns reuse on against a
fake that speaks both protocols, and the live suite runs with it on. A case in
`runtime-topology` compares reused and ordinary clients call by call.

`pnpm test` loads each product module once per worker, not once per test file.
A test file that replaces a module with a fake (`vi.mock` or `vi.doMock`) still
gets a module cache of its own. The suite finds those files by reading the
sources, so a new one needs no list entry. `make test-unit-isolated` gives
every file its own module cache, and the Test workflow runs the unit tests
that way. It catches a file that passes only because an earlier file left
something loaded.

`make test-release` is the pre-tag gate for a release commit. It runs what the
Test workflow runs on that commit: static checks, unit tests, template
validation, and the offline packaged end-to-end lane. It needs the Docker CLI
and Bun, but not a Docker daemon.

Before a release is tagged, record one green run of the gated git provider
tranche against both providers. The run is not part of `make test-runtime`,
because it needs provider credentials:

```bash
TEST_RUNTIME_GIT_PROVIDERS=github,gitlab \
TEST_RUNTIME_GITHUB_REPO=https://github.com/<owner>/<repo>.git \
TEST_RUNTIME_GITHUB_SOURCE=<source> \
TEST_RUNTIME_GITLAB_REPO=https://gitlab.com/<group>/<repo>.git \
TEST_RUNTIME_GITLAB_SOURCE=<source> \
pnpm exec vitest run --project runtime-live tests/runtime/live/git-https-provider.live.test.ts
```

Each repository is a dedicated private repository. Each `<source>` names an
existing `runfree credential source` whose token can only read and write that
repository. The tranche never reads `GH_TOKEN`, `GITLAB_TOKEN`, or `gh auth`.
`TEST_RUNTIME_GITHUB_LFS_REPO` and `TEST_RUNTIME_GITLAB_LFS_REPO` are optional
and name a repository with a committed Git LFS object; without them the LFS
case skips. On GitHub the LFS case proves a download batch is a read with the
credential; on GitLab, where LFS is not mediated, it proves the download batch
waits for approval and, once approved, reaches GitLab with no credential and is
refused there. When the gate names a provider and one of its inputs is
missing, the run fails. The file header lists every input.

`make test-all` runs every layer in this table plus Docker Compose template
validation. It requires the Docker CLI and a reachable daemon.

The packaged layer never falls back to `bin/runfree.js`, `src/cli.ts`, an
interpreter, or a binary on `PATH`. `RUNFREE_E2E_ARTIFACT` must name one
absolute executable file. The build-and-test entrypoint is:

```bash
scripts/run-cli-e2e.sh
```

To validate an existing candidate without rebuilding it:

```bash
RUNFREE_E2E_ARTIFACT="$PWD/dist/runfree" scripts/run-cli-e2e.sh --no-build
```

For the real-Docker packaged lifecycle:

```bash
TEST_RUNTIME_BACKEND=docker-desktop scripts/run-cli-e2e.sh --live
```

Set `KEEP_TMP=1` to retain disposable worlds. Each failure prints the command,
working directory, outcome kind, captured output, declared environment names,
and a bounded world tree. Known secret values are redacted.

## Affected Live Tests

`make test-runtime-changed` runs only the live files a change can affect. Each
file that passes leaves a record of the functions it ran, in every process it
started, and of its other inputs. The file runs again when one of those
changes.

```text
change --> compare with the record --> run those live files --> new record
```

- The first run on a host has no record, so it runs every live file.
- File contents are compared, not commits, so uncommitted changes count.
  Comments and types do not.
- A change to the proxy, an image, a dependency, the test setup, or a file
  the tool does not recognize runs every live file.
- A file that fails, or whose record does not show the CLI running, leaves no
  record and runs again.
- The record is one file per Docker backend in the developer cache. Every
  worktree shares it, and nobody edits it.

`make test-runtime-changed-plan` prints the choice and the reason for each
file, and runs nothing. After a change that every launch runs through, it
names every file.

The record holds what a file ran when it last passed. A result that depends on
something else, such as the network, the Docker version, or time, does not
make a file run again. Run `make test-runtime-core` for every change it covers
and `make test-runtime` before a release, as before.

The CLI's code is grouped in layers, and a file may import only from its own
layer or one below. `make test-static` fails on a new upward import
(`scripts/check-import-direction.ts`). Imports that already point up are in a
list that may only get shorter. Fewer of them means fewer live files per
change.

## Packaged Scenario Scope

The packaged suite covers one scenario per major public contract area:

- artifact, version, and hierarchical help;
- first initialization, stable project identity, and a null second run;
- paths with spaces, non-ASCII paths, and a restrictive `umask`;
- pre-v4 config refusal with no owned-state change;
- credential source plus curated service enablement;
- user-defined service import and pinned definition evolution;
- offline interrupted-session inventory and hostile evidence handling;
- host inbox import, cleanup, compatibility, and unsafe-entry handling;
- parser refusal with unchanged owned state;
- an unsafe-symlink pre-mutation check;
- fail-closed exact control and image approvals before a Docker build;
- one real-Docker lifecycle workflow.

Offline scenarios run in parallel. The Docker scenario runs alone. There are no
blanket retries. A flake is a harness or product defect.

Every test declares one evidence label. The reporter prints the label and can
write a JSON inventory through `RUNFREE_E2E_REPORT`. Each record also names its
scenario, physical layer, cadence, implementation status, selected owned-state
areas, required programs, cleanup contract, exact test file, and exact test
name, and the report lists blocked work separately. Modeled steps name their
limits. The required lane has no real service credentials.

## Output Gates

`scripts/emitted-commands.test.ts` (run by `pnpm test` and `make test-static`)
parses every `runfree ...` command the CLI can print — the remedy registry in
`packages/cli/src/remedies.ts` plus every hand-written `runfree <command>`
string literal in the emitting modules — under the real command parser. A
remedy that names a command, subcommand, or flag that does not exist fails the
suite. Emit next-step commands through the registry rather than as string
literals. The checks on public docs and user-visible terminology are listed in
[What the checks enforce](writing-docs.md#what-the-checks-enforce).

## Mutation Testing

`make test-mutation` runs Stryker over the modules named in
`stryker.config.mjs`, using only the test files that exercise them
(`vitest.mutation.config.ts`). It is not a gate. Run it by hand after
changing one of those modules or its tests, and keep the surviving mutants
explained: a survivor is either an equivalent mutant (the change cannot be
observed) or a missing assertion, and a missing assertion gets a test. The
HTML and JSON reports land under `local/mutation/`, which git ignores.

Baseline (first complete run, 2026-11-08, 2869 mutants, about 18 minutes
with four runners): a later run that scores lower than its baseline on a
module is a regression in that module's tests. "Score" counts every
mutant; "covered" counts only mutants some test reaches.

| Module | Score | Covered | Mutants | Survived |
| --- | --- | --- | --- | --- |
| `session-teardown-in-flight.ts` | 100.0 | 100.0 | 11 | 0 |
| `graphql-classify.ts` | 85.1 | 85.6 | 125 | 25 |
| `session-disruption.ts` | 79.4 | 81.8 | 27 | 6 |
| `mcp-classify.ts` | 70.8 | 75.6 | 402 | 136 |
| `approvals.ts` | 65.1 | 71.4 | 637 | 255 |
| `session-admission-pending-reclaim.ts` | 59.9 | 68.7 | 252 | 115 |
| `denial.ts` | 57.1 | 61.8 | 370 | 229 |
| all | 65.2 | 70.9 | 1824 | 766 |

The survivors are not yet explained one by one. The largest groups, and the
first to work through, are the refusal sentences and remedies in
`session-admission-pending-reclaim.ts` and `denial.ts` (tests assert the
outcome, rarely the text) and the grant bookkeeping in `approvals.ts`.

## Proof Limits

- Offline Docker and credential-provider stubs prove CLI orchestration and
  side-effect order. They do not prove daemon or provider compatibility.
- The managed-agent live scenario replaces the pinned Claude executable with a
  project-image recorder. It proves Runfree's managed launch, not Claude Code.
- Detailed runtime security behavior remains in `make test-runtime`; the
  packaged live scenario proves that the shipped executable reaches that
  runtime boundary.
- The suite does not yet allocate a pseudo-terminal. Interactive wizard and
  color-on-terminal cells require an approved maintained PTY dependency.
- Pull-request CI validates the candidate it compiled from source. The release
  pipeline runs the Test workflow's checks (static checks, unit tests, template
  validation, offline packaged E2E on a binary built from source); it does not
  run this lane against the signed archive.
- Nothing in these layers proves the live runtime on a platform where
  `make test-runtime` has not been run. Source tests passing on Linux CI is not
  evidence about macOS with Docker Desktop, and a live run on Docker Engine
  is not evidence about Docker Desktop, or the reverse.
- `make test-runtime` needs a Docker host and runs by hand; neither
  pull-request CI nor the release pipeline runs it.
- Antigravity lists its skills only after a login, which the live suite does
  not have. The suite checks that the `runfree` skill is at a path Antigravity
  reads, not that it is in Antigravity's listing.
- The git provider tranche covers only the token types its sources use. It
  is the only layer that talks to a real git provider.
- Older-reader compatibility is tested by replaying the policy readers of
  earlier releases, frozen as source under `tests/fixtures/release-*`, not by
  running an old binary.
- The live fixture cannot shift the Docker VM clock. The rule that a lagging
  guest clock cannot extend a lease has unit tests only.
- The static check that keeps Docker command lines in one module sees only
  literal `docker` strings outside its reviewed allowlist. It does not see
  command lines built from a parameter, or new ones added inside an
  allowlisted file.

The harness is POSIX-only. Process groups, signals, permission modes, `umask`,
and symlinks need different implementations for Windows.
