# Troubleshooting

Runfree refuses rather than guesses. Most of what looks like a failure is a
refusal with a named remedy, so read the last line of the message first: it says
what did not happen, and usually names the command that fixes it.

## A request was blocked

The agent sees a 403 naming the host, and the session prints a blocked-host
summary on exit.

```bash
runfree doctor
```

`doctor` reads structured proxy denial events, groups them by host with request
counts, and prints the exact `runfree host add` or `runfree host rules` command
that would allow each one. A denial caused by a request rule rather than the
allowlist gets a method-widening suggestion instead.

To watch as it happens:

```bash
runfree logs proxy --verbose
```

Before allowing a host, decide whether you want the agent to reach it. A blocked
request is the boundary working.

## An upload is refused as too large

The agent gets a 413 with reason `request-body-too-large`, and `runfree
doctor` prints:

```text
<host>: a request body over the proxy's per-request limit was refused with a 413 (1 request)
```

The proxy accepts at most 64 MiB per request body, on every backend, and
refuses a larger one before it reaches the host: no credential was added and
nothing was sent. The 413 body names the size the request declared. No policy
setting raises the limit. Send a smaller body: split the upload into parts,
or move the data another way. Nothing else is affected; the agent's next
request on a new connection goes through.

## Policy edits had no effect

Editing `.runfree/network-policy.json` changes *desired* policy. Nothing changes
at runtime until a host-owned approval selects a compiled effective policy generation.

```bash
runfree policy status     # desired, approved, and selected identities
runfree policy diff       # what drifted from the approval
runfree policy review     # canonical desired policy and its authority
runfree policy approve    # approve exactly one desired subject
runfree policy use-approved
```

That separation is deliberate: the agent can write the desired file, and writing
it must not grant network authority. See
[`security.md`](security.md#trust-boundary).

## A policy change is saved but not applied (proxy from another build)

A policy command (`host`, `host-service`, `credential`, `service`, `mcp`, or
`policy use-approved`) publishes an effective policy generation only to a
proxy built from the same release as the CLI. After an upgrade or downgrade,
the running proxy can be from another build (a missing image-input label
counts as another build). What happens then:

| Situation | What happens | Remedy |
| --- | --- | --- |
| The runtime can be replaced compatibly | The command warns that running sessions lose network access for up to one heartbeat (30 s) plus adoption, replaces the proxy as `runfree up` does on the effective policy generation already selected, and publishes only after the new proxy's label matches. It refuses before any Docker work if the runtime isolation settings or desired policy differ from the approved controls. | None if it succeeds. If the replacement fails, the change is saved but not applied and the selection is unchanged; fix the reported cause and rerun the command. |
| Active sessions use an incompatible admission epoch or control-plane topology | The change is saved and reported as not applied. | Wait for the sessions to end, then run `runfree policy use-approved`; or run `runfree rebuild` now. |
| A session launch beside live sessions | The launch never replaces the proxy; it reports the change as waiting. | Run `runfree up`, then `runfree policy use-approved`. |
| A proxy of another build appears while the change is being published | The previous selection is restored and the command fails. | Retry the command. |

See [Older Readers](security.md#older-readers) for why the check exists.

## A host cannot be removed

`runfree host remove` refuses a host something still references. Usually a
service owns it.

```bash
runfree host explain <host>    # who holds this host and why
runfree service explain <id>
runfree service disable <id>   # removes the service's hosts unless still required
```

`service disable` leaves a host you added yourself with `runfree host add`,
because that is a separate authority. Remove that one afterwards.

If no `runfree host add` entry exists, the host comes only from a service.
`runfree host remove` then refuses and names `runfree service disable <id>`,
or `runfree service enable <id> --skip-host <host>` when the service can skip
that host.

## A host rule on a service host is refused

`runfree host rules <host>` stores a setting on a service host with the
service. It refuses in these cases:

- **`<host> has a direct rule that replaces the rule from service <id>`.** An
  older direct rule overrides the service rule. Run the printed
  `runfree host rules <host> --clear`, then set the rule again.
- **Two services allow the host.** Repeat the command with
  `--service <id>` for the service that owns the rule.
- **The host's service is in the other layer.** Add or drop `--local` as the
  message says.
- **The setting is broader than the service allows.** On an OAuth token host
  you can only narrow the service's methods and paths.
- **`service <id> has no git handling for <host>`.** `--deny-git-push` works
  only on a host where the service handles git. Use `--method` or
  `--write deny` instead.

`runfree service diff --apply` and a re-run of `runfree service enable` refuse
when a saved setting no longer fits the service. Each message names
`runfree host rules <host> --clear --service <id>`. See
[Manage hosts](cli.md#manage-hosts).

## The runtime will not start

```bash
runfree status       # containers and audit state for this project
runfree resources    # every Runfree Docker resource for this project
```

Common cases:

- **An unclaimed container.** A container with this project's label that
  Runfree does not recognize hits the unclaimed-container refusal. `runfree rebuild` is the remedy;
  `runfree destroy` is the heavier one.
- **A live session blocks the operation.** `runfree stop` and
  `runfree runtime reload-policy` refuse while sessions are live. Close the
  sessions, or pass `--force` once you know what it ends.
- **Docker is not reachable.** Runfree needs Docker Desktop (macOS) or Docker
  Engine (Linux) running with Docker Compose. Check `docker version` first.
- **`cannot start an agent for root`.** On Linux the agent runs with
  your uid and gid, and it must not run as root. Run `runfree` as a normal user
  that owns the project, without `sudo`. That user needs access to Docker. The
  message can also name a user whose primary group is root (gid 0).
- **Permission denied under `/workspace` on Linux.** The agent has your uid, so
  it can use the files you own. Files that belong to root or to another user
  stay closed to it. Change their owner on the host to your user.
- **A warm launch asks for a retry.** `the session state changed during a warm
  launch; retry the command to validate the runtime fully` (or `a lifecycle
  record appeared during a warm launch; ...`) means another session changed
  while this launch checked it. Run the same command again; the retry
  validates the runtime fully.
- **The launch exits 111.** The session entry did not see the proxy activate
  the session in time, so it stopped and teardown removed it. Run the command
  again; if it repeats, check `runfree status` and `runfree logs proxy`.
- **Docker died under a live session.** The next start finishes the
  interrupted teardown only when Docker can prove it safe; otherwise it
  refuses. Retry once Docker answers or the owning `runfree` process has
  exited. Use `runfree destroy --force` when the owner cannot be proved dead,
  or `runfree rebuild` when the session container is still running.
- **`runfree stop` kept the control-plane selection.** If stop warns `could not
  prove the stopped runtime's proxy and networks are gone, so its
  control-plane selection was kept` and the next start refuses, run
  `runfree destroy`.
- **The start refuses with `proxy creation inventory is unavailable`.** The
  message names the Docker query that failed, its exit status, and Docker's
  first error line. Retry once Docker answers. When both project networks
  were deleted and no session remains, the next start discards the pending
  proxy replacement and starts fresh by itself. If one network still exists,
  or a session record remains, run `runfree destroy`.

## Leftover helpers could not be confirmed removed

```text
runfree error: ephemeral helpers could not be confirmed removed (...); run `runfree up` to retry, or `runfree destroy --force` to reset the project
```

Startup runs short-lived helper containers (deny probes, CA bundle render,
dependency preparation). If an earlier run died while one was active, the next
`up`, launch, or `runtime reload-policy --force` removes them before it admits
any session. This refusal means that cleanup could not prove they are gone:
Docker was slow or a listing failed. Nothing was started.

```bash
runfree up                 # retry; usually enough once Docker is responsive
runfree destroy --force    # reset the project runtime if it keeps failing
```

`destroy --force` ends live sessions. See
[Ephemeral Helpers](architecture.md#ephemeral-helpers) for the mechanism.

## A container lacks session identity proof

```text
runfree error: session-container reconciliation refused untrusted-container: container lacks exact Runfree session identity proof; run `runfree sessions` to inspect sessions, or `runfree destroy --force` to clear residue whose owner cannot be proved (this destroys the whole project runtime and ends all of its sessions)
```

A container carries this project's labels and looks like a session, but its
labels do not prove which session it is. Runfree will not admit a session
next to it, and will not remove it, because it may be a live session whose
record was lost. Leftover helper containers no longer cause this refusal;
startup removes them.

```bash
runfree sessions           # check for a session you still need
runfree destroy --force    # remove the unproved container with the runtime
```

## No free helper address

```text
runfree error: ... denial probe did not run: no free ephemeral-helper address in 172.x.y.13-.19 on agent_internal; close port forwards with `runfree forward stop`, remove any other container holding those addresses, or run `runfree destroy --force`
```

The startup deny-probe helper takes an address from a reserved block,
`.13`–`.19` on `agent_internal`, outside the session pool. Port forwards and
other containers attached to that network can fill the block. Startup refuses
rather than let the helper use a session address.

```bash
runfree forward status
runfree forward stop
runfree resources          # other containers on this project's networks
runfree up
```

If the message says a pinned address `is already in use` instead, another
container holds that one address. Retry `runfree up`; if a container Runfree
does not own holds it, remove that container or run `runfree destroy --force`.

## Startup is slow

`RUNFREE_TIMINGS=1` prints one `timing:` line per lifecycle phase to stderr,
plus a `startup-ops` count and total time for each kind of subprocess:

```bash
RUNFREE_TIMINGS=1 runfree up 2>&1 | grep 'timing:'
```

The categories name the command and Docker subcommand only, never
arguments, ids, or output, so the lines are safe to paste into an issue.

The first start after an upgrade that changes the agent image inputs
rebuilds the image and is expected to be slow.

The CLI reuses its Docker clients instead of starting one per call. To rule
that out as the cause of a problem, start one per call for a single command:

```bash
RUNFREE_DOCKER_LINK=0 runfree up
```

This is slower and changes no check.

## A host service is refused or unreachable

`runfree host-service add` checks the port before it writes any policy:

| Refusal | Remedy |
| --- | --- |
| `port <port> is refused: ...` | The port is Docker's, Runfree's own, or in Runfree's MCP callback block. Run the service on another port. |
| `no process listens on 127.0.0.1:<port>` | Start the service on the host first. |
| `no visible listener on 127.0.0.1:<port> or *:<port> (found: ...)` | The service listens only on another address, such as `[::1]`. Bind it to `127.0.0.1`. |
| `127.0.0.1:<port> is published by a container (docker ps)`, or `is owned by Docker Desktop (a published container port)` | A container publishes the port, on Docker Desktop or Docker Engine. A container is not a host service; stop publishing the port or use another one. |

After approval, `runfree status` warns when the service drifts:
`host service <name> (127.0.0.1:<port>): no listener`, `owned by Docker
Desktop`, `published by a container (docker ps)`, or `listener changed to
<command>`. Restart the service, or remove
and add it again to approve the new process.

A service added while a session runs appears only in the next session. If
`runfree status` shows `host-service gateway: unavailable (...)`, every host
service stays refused until `runfree rebuild`, which ends every session. If
another project's `runfree forward` or `runfree vnc` refuses a port because the
host-service registry is corrupt, run:

```bash
runfree host-service list --repair
```

If the repair names a project whose state cannot be read, repair or destroy
that project, or remove its state directory when the checkout is gone, then
run the repair again.

`runfree doctor` reports host-service denials apart from host denials:
`host-service-not-configured` suggests `runfree host-service add` when the
name and port are valid, and `host-service-unavailable` or
`host-service-capacity` point to `runfree status`.

See [Host Services](cli.md#host-services).

## Host Git is too old or missing

Runfree needs host Git 2.48 or newer for full worktree support (see
[Git worktrees](cli.md#git-worktrees)). Upgrading Git fixes every message
below; on Ubuntu, `sudo add-apt-repository ppa:git-core/ppa && sudo apt install git`.

| Message | What to do |
| --- | --- |
| `host Git <version> is older than 2.48: Git worktrees created inside the sandbox will make this repository unreadable to host Git; ...` | A warning; the launch continues. Do not create worktrees inside the sandbox until you upgrade. |
| `host Git <version> is older than 2.48 and cannot read this repository, which uses relative worktree links; ...` | A warning; the repository already uses relative links, so host Git cannot read it now. Upgrade. |
| `host Git not found: Git worktrees created inside the sandbox will make this repository unreadable to host Git older than 2.48; ...` | A warning for a non-Git project. Install Git 2.48 or newer. |
| `host Git not found: Runfree needs Git to check this repository's worktree layout; ...` | A refusal in a Git repository, before any state is written. Install Git. |
| `this Git worktree layout requires host Git >= 2.48 (found <version>); remove or move the nested worktree ...` | Remove or move the nested worktree (`git worktree remove <path>`), or upgrade. |
| `this Git worktree layout requires host Git >= 2.48 (found <version>); run runfree from the main checkout ...` | Run Runfree from the main checkout, or upgrade. |
| `repairing worktree links requires host Git >= 2.48 (found <version>); upgrade Git` | Upgrade, then run `runfree git repair-worktree-links` again. |

The same refusals apply to commands that write checkout-local policy, such as
`runfree init`, and to a running runtime that finds its Git layout changed
(a reused launch, a proxy restart, or dependency overlay planning). On Git
2.48+ an unsupported layout instead names the repair command to run on the
host from the main checkout.

## A write is being held

With approve-on-write active, an outbound write waits for a host-side decision.
Run `runfree approvals --watch` to stay attached as the approver, and
`runfree approvals --clear-deny` to bring back prompts you told Runfree to stop.
The rest of the flow is in [Approve-On-Write](cli.md#approve-on-write).

## A headless run's request fails with `credential not selected for this run`

A run uses only the credentials that `--credential` names, and none without
it. The 403 names the flag to add, for example:

```bash
runfree run claude --prompt-file task.md --credential github
```

## A headless run cannot use an MCP server

A run uses only the MCP servers that `--mcp` names, and none without it. The
agent does not list the others, and a request to one gets a 403 with
`x-runfree-blocked: mcp-server-not-selected`. Name the server:

```bash
runfree run claude --prompt-file task.md --mcp linear
```

- `<agent> has no such MCP server in this project`: use a name from the list
  it prints.
- `the project's MCP servers or their credentials changed while the run
  started`: start the run again. It then uses the new setup.
- `the project's Codex config.toml could not be read`: fix or remove that
  file, then start the run again.

## A headless run exits 65, 66, or 68

`runfree run` never prompts, so a step that would ask refuses instead:

- **65, `the headless run did not start`.** Fix the named approval, service
  review, or credential source in a terminal first. Each refusal prints its
  fix:
  - `run refused (65): <name> uses the 1Password app, which may ask`: a run
    reads 1Password only through a
    [connection source](cli.md#1password-connection-sources). Run the printed
    `runfree credential set-source ... --via <connection>` command. A command
    source is refused the same way; use the printed `--from-env` fix. If the
    prompt does not need that credential, leave it out of `--credential`.
  - `--credential <name>: the project's approved policy has no such credential`:
    use a name from the list it prints, or approve the policy that adds it.
  - A locked login Keychain: log in to the Mac, so that the login Keychain is
    unlocked, then run again.
  - A connection login that is missing or that 1Password refuses: run
    `runfree credential source login <connection>`, then
    `runfree credential source check <connection>`.
  - `Pi operational network access is not enabled.`: run
    `runfree service enable agent-pi` once in a terminal.

  `runfree credential status` shows, for each binding, whether a run can read
  it.
- **66, `another headless run holds this project's run lock`.** Wait for the
  other run. If it is gone, find its session with `runfree sessions` and
  remove it with `runfree stop`; the next run reclaims the lock.
- **68, `warning: <n> writes were denied (headless)`.** The agent succeeded,
  but the proxy denied writes. Allow or deny those writes explicitly, or pass
  `--accept-denied-writes` if the denials are expected. `run.json` lists,
  under `askExposure`, every host and MCP endpoint that would ask.

`run.json` in the run record counts the denied writes. See
[Headless runs](cli.md#headless-runs).

## A headless run stays in `runfree sessions` after its result

A run ends when the agent exits. If the agent's last event closed its turn,
Runfree stops the container 30 seconds later. A run that is still listed
long after its result printed more output after that event, so check the end
of `transcript.jsonl` in the run record. Run `runfree stop --force` to end the
session; the next `runfree run` reclaims the run lock. Pass `--timeout` to
bound later runs.

## An interrupted session will not resume

`runfree resume` refuses before it starts anything, so a refusal never leaves
a half-started session.

| Message | Cause | Remedy |
| --- | --- | --- |
| `another terminal is resuming this session` | Another terminal holds the claim on this conversation. | Use that terminal. If its process is gone, the claim clears on a later `runfree resume`. |
| `the session record changed; run runfree resume again` | The record changed after the list was read. | Run `runfree resume` again. |
| `a runtime lifecycle change is in progress; run runfree resume again` | Another Runfree command is starting, stopping, or repairing the runtime. | Wait for it, then run `runfree resume` again. |
| `runfree resume cannot claim this session: the host boot id or this process's start time could not be read ...` | Runfree could not identify its own process, so it cannot keep two terminals from resuming the same conversation. | Run it again. If it repeats, check that `ps` works in this shell. |
| `Claude saved no conversation for this session ...` | The Claude session ended before the first message, or `/clear` or `/resume` moved it to another conversation. | Run `runfree resume` and choose the row for the conversation you want. |
| `... is no longer valid: the Codex conversation match changed` | The Codex history changed after the picker was built. | Run `runfree resume` again and choose from the new list. |

If a resume fails after you chose to resume it, the same question appears the
next time. Choose "Forget it" to stop being asked about that session; it
starts nothing and only marks the record done.

## Git over HTTPS fails

| Condition | What happens |
| --- | --- |
| No token stored for the service | For a service that allows it, the request goes out anonymously, with any agent `Authorization` removed. Public fetches work; private fetches and pushes get 401 from the provider. |
| Token expired or revoked | 401 from the provider. Refresh the source, then run `runfree credential sync`. |
| Token cannot reach the repository | 403 or 404 from the provider. |
| Push refused by policy or approval | The proxy refuses with `git-push-denied`, `write-denied`, or a `write-approval-*` reason, before any upstream connection or token read. |
| Path the proxy cannot read unambiguously | No credential is attached; write classification is unchanged. |
| Agent points a remote back at SSH | The connection fails; the sandbox has no SSH egress. |
| Service enabled at an older revision | Git requests carry no proxy credential, so private fetches and pushes get 401. Run `runfree service diff --apply`. |

See [Git over HTTPS and SSH remotes](cli.md#git-over-https-and-ssh-remotes).

## An MCP login waits for approval

On an `ask` host, an MCP login or refresh normally passes as an OAuth protocol
read. If one waits for approval and the denial says:

```text
This OAuth token request names a client metadata URL as its client_id that
Runfree does not recognize. ...
```

the client sent a URL `client_id` other than the published Claude Code or
Codex one. The issuer would fetch that URL, so the request counts as a write.
The denial does not repeat the URL. Approve it with `runfree approve <id>` only
if you expect that client. See [MCP](cli.md#mcp).

## A Codex MCP login says `Address in use`

```text
mcpServer/oauth/login failed: failed to login to MCP server '<server>': Address in use (os error 98) (code -32603)
```

An earlier `/mcp login` in the same session is still waiting for your browser.
Codex keeps the session's callback port for up to 5 minutes, and a second
login does not replace the first.

Exit Codex and run `runfree mcp auth codex <server>`. It prints the URL on one
line. To log in from the Codex UI instead:

1. Exit Codex and start a new `runfree codex` session, or wait 5 minutes.
2. Type `/mcp login <server>` once.
3. Codex prints `Failed to open browser for https://...`. This is expected:
   the login is waiting. Copy the whole URL, across all its lines and without
   the `: No valid browsers detected` ending, and open it in your host browser.

If Codex prints no URL, it found a browser inside the container and sent the
URL there. Runfree hides the `BROWSER` variable from Codex for this reason, and
passes it on to the commands that Codex runs. It does not hide an
`x-www-browser` or `xdg-open` command in your project image, or a `BROWSER`
value that contains a single quote or a control character. In those cases, use
`runfree mcp auth codex <server>`, which always prints the URL.

## An OAuth request was refused as not mediated

The agent gets a 403 with reason `oauth-endpoint-not-mediated`, and `runfree
doctor` prints:

```text
<host>: an OAuth token or client registration request the proxy does not mediate was refused (1 request)
```

The host is allowed, but the proxy holds MCP OAuth tokens and does not
mediate this endpoint, so it refused the request before it reached the host.
The denial names the cause:

| Denial says | Cause | Remedy |
| --- | --- | --- |
| `Only MCP OAuth settings allow this host`, or `The OAuth settings of an MCP server name this host` | A token or registration request to an endpoint that no server's metadata named, on a host that `mcp enable` added. | If an MCP server's login uses it, run `runfree mcp enable <agent> <server>` again so the endpoint is recorded. Otherwise `runfree mcp revoke <agent> <server>`. |
| `its body is larger than 16 KiB`, `it is multipart/form-data`, `its body has no Content-Length`, or `cannot be decoded` | The proxy could not check the body of a request to a host only MCP allows. A declared charset other than UTF-8 or US-ASCII, or a NUL byte, counts as undecodable. This can refuse an ordinary upload to an `--oauth-host` host. | If the host should take ordinary uploads, `runfree host add <host>`. This also ends the token-request refusal there: a token request the proxy does not mediate then returns real tokens to the agent. |
| `Runfree blocked this WebSocket upgrade.` and `This is a WebSocket upgrade. The proxy cannot read its reply` | A WebSocket upgrade where the proxy guards OAuth: to a host only MCP allows, to an OAuth endpoint a server claims, or with a grant in its query to a host the OAuth settings guard. The reply could carry real tokens. The body names the cause with the same lines as above, but shows a literal `<host>`; `runfree doctor` shows the real host. | The body gives the remedy. With `The proxy mediates this OAuth endpoint for HTTPS requests only`, send the request over HTTPS instead. On a host only MCP allows, it also offers `runfree host add <host>` for a host that should take WebSocket connections, with the same warning as above. Otherwise follow the matching row above. |
| `another use of the host conflicts with that claim` | A server's claim on this endpoint was dropped: a credential, a service, or another MCP server now uses the host. The launch printed a warning that names it. | Remove the conflicting use and run `runfree mcp enable <agent> <server>`, or `runfree mcp revoke <agent> <server>`. |
| `More than one OAuth server claims this endpoint` | Two servers' metadata name the same endpoint, so neither mediates it. | `runfree mcp revoke <agent> <server>` for one of them. |
| `The OAuth mediation policy of the proxy is unavailable` | The proxy could not load its OAuth policy, so it refuses every token request it cannot mediate. | Run `runfree doctor` on the host. |

## A shared MCP login is blocked

A launch warns `Runfree could not store which agent holds its shared OAuth
login in <file>`. One server enabled for both agents shares one login, and
Runfree stores which agent owns it. Until it can write that file, the proxy
blocks the server's OAuth login. Make the file and its directory writable and
launch again, or remove the server's OAuth hosts with
`runfree mcp revoke <agent> <server>`.

## `mcp enable` refuses an OAuth host

`mcp enable` stops with `cannot use <url or host> for <agent> <server>:` and
`nothing was saved` when the host or endpoint fails the
[host rule](cli.md#oauth-hosts-on-another-host): the proxy injects a
credential there, a curated service uses the host, or another MCP server uses
it. For a well-known host such as `github.com`, the message names the
static-token path: add an `Authorization` header to the server entry and bind
it with `--from-env`. For a host another server uses, revoke that server
first or remove the `--oauth-host`.

## Credentials are not reaching the proxy

```bash
runfree credential status
runfree credential sync --verbose
```

The real token is resolved on the host and held by the proxy. If the agent sees
a placeholder, that is correct. An empty or stale value usually means the host
source failed: run the source command yourself and check it prints a token.

A native Claude or Codex login is a different thing and does not appear here.
See the login steps in [the README](../README.md#3-run-an-agent).

## Claude forgot its onboarding or trusted folders

Runfree keeps each project's `~/.claude.json` for Claude between sessions. Two
cases start it fresh:

- Runfree found something other than a plain file in its place (a link, a hard
  link, a special file, or an oversized file). The launch prints "moved ...
  aside ... and started a fresh one". The old entry goes to the project's
  `claude-json-refused` state folder and is never read again. The next launch
  deletes it; a folder stays there until `runfree destroy`.
- A session was running while you upgraded from a version that kept the file
  directly in the project's state folder. The first launch after the upgrade
  moves the file; changes the older session makes after that are not kept.

In both cases, finish Claude's setup once more in the next session.

## Dependencies behave oddly inside the container

Dependency directories live in Runfree-owned volumes, not in the host checkout.
Start with `runfree deps doctor`, then see
[Dependency Overlays](cli.md#dependency-overlays).

## Still stuck

- `runfree help <topic>` has task guides for network, credentials, services,
  MCP, dependencies, images, and diagnostics.
- [`cli.md`](cli.md) is the full command reference.
- To find the hosts a project needs, see
  [Audit network discovery](cli.md#audit-network-discovery). Audit mode widens
  what the agent can reach while it is on; close it with `runfree audit off`.
- Bugs and feature requests go to GitHub Issues with the version, host and
  Docker versions, the command, and a sanitized reproduction.
- A suspected vulnerability goes to private reporting, never a public issue. See
  [`../SECURITY.md`](../SECURITY.md).
