# CLI Reference

Runfree commands are host-side controls for a per-project sandboxed agent runtime.

```bash
runfree [--workspace <project-dir>] [claude|codex|pi|antigravity]
runfree [--workspace <project-dir>] <command> [args...]
```

Use `runfree help` for generated help from the current binary, and `runfree <command> --help` for exact command options.

## Global Options

| Option | Use |
| --- | --- |
| `--workspace <project-dir>` | Target a project directory other than the current directory. Put it before the command. |
| `--quiet` | Suppress the session-end blocked-host summary for runtime/agent commands. |
| `--verbose`, `-v` | Print extra startup diagnostics for runtime/agent commands, the full `status` diagnosis, and the stack trace of an unexpected error. Every command accepts it. |
| `-h`, `--help`, `help` | Show help. |

## Output Conventions

Runfree separates results from diagnostics by stream and by prefix, so a
script can capture one without the other and an operator can tell a refusal
from a crash at a glance.

| Output | Stream | Shape |
| --- | --- | --- |
| Command result or report | stdout | Unprefixed. The only thing a command writes to stdout. |
| Progress and information | stderr | `runfree: <message>` |
| Warning | stderr | `runfree warning: <message>` |
| Refusal or failure | stderr | `runfree error: <message>`, exit status 1 (or the status the refusal names). No stack trace. |
| Unexpected error | stderr | `runfree error: <name>: <message>` plus the causes; the stack trace prints only with `--verbose`. |
| Interactive prompt | terminal | Never written when stdin or stderr is not a terminal. |

A multi-line diagnostic prefixes its first line and indents the rest by two
spaces. When stderr is not a terminal, every line carries an ISO timestamp;
`RUNFREE_LOG_TIMESTAMPS=1` or `=0` overrides that choice. Warnings observed
during a command print before the command's result or its final error, with
the time they were observed. Ctrl-C, SIGTERM, and a closed terminal (SIGHUP)
restore the terminal and exit 130, 143, or 129; an attached session is stopped
and torn down first, and a second signal shortens the stop grace to none.
`runfree run` stops its session first and exits 67 (see
[Headless runs](#headless-runs)).

`runfree doctor --json`, `runfree policy status --json`, and
`runfree policy apply --from-file <file> --json` print one JSON object on stdout, also when they
fail. It holds `version` (now `1`) and `ok`. When `ok` is `false`,
`error.code` is a fixed code and `error.message` is the text for people. The
`runfree error:` line and the exit status stay the same as without `--json`.
A wrong flag or a missing argument is refused before the command starts and
prints no JSON.

`RUNFREE_TIMINGS=1` adds `timing:` lines on stderr: one per lifecycle phase,
and one `startup-ops` line per subprocess category with its count and total
time. A category is the command name plus, for Docker, its subcommand; never
arguments, ids, or output. See
[`troubleshooting.md`](troubleshooting.md#startup-is-slow).

A failure's last line states what did not happen in your nouns ("claude did
not start", "nothing was destroyed"). A next step is always a complete
`runfree ...` command you can paste. A widening suggestion for a host rule
repeats the host's whole current rule plus the change, and prints the rule you
get. `runfree host rules` changes only the fields its flags name, but a new
`--method` or `--request-path-prefix` list replaces the old list. A policy
change made before the runtime is started reports `effective policy: saved;
applies when the runtime starts` and exits 0.

## First Run

```bash
cd ~/code/my-project
runfree init
runfree
```

On a TTY, `runfree init` opens a short wizard. It detects common project manifests, Git remotes, and host credential helpers, then offers a reviewable policy/source plan. Non-TTY `init` and `init --yes` scaffold only.

The scaffold is desired policy only. The first runtime start reviews exact
project, checkout-local, runtime-isolation, and optional image subjects before
publishing host-owned effective controls. A non-interactive start that needs
new authority fails with exact `policy approve`/`control approve` commands.

Created project files include:

```text
.runfree/.gitignore
.runfree/runfree.json
.runfree/network-policy.json
```

## Agent Runtime

| Command | Purpose |
| --- | --- |
| `runfree` | Start or reuse the sandbox and run the configured default agent. |
| `runfree claude` | Run Claude Code in the sandbox. |
| `runfree codex` | Run Codex in the sandbox. |
| `runfree pi` | Run Pi in the sandbox. |
| `runfree antigravity` | Run the Antigravity CLI (`agy`) in the sandbox. It has no headless `runfree run` support yet. `runfree resume` continues the latest Antigravity conversation in the workspace, not necessarily the interrupted one, and prints a warning saying so before `agy` starts; use `/resume` inside `agy` to pick another. |
| `runfree shell` | Open a zsh shell in the agent container. |
| `runfree run <agent> --prompt-file <file>` | Run one agent turn without a terminal, for a scheduler or a script. See [Headless runs](#headless-runs). |
| `runfree up` | Start or reuse the Docker Compose runtime without attaching an agent. |
| `runfree rebuild [--yes]` | Rebuild/recreate the runtime. Confirms before killing active sessions unless `--yes` is used. |
| `runfree stop [--force]` | Stop this project's services. Requires `--force` while live or unprovable session owners remain, while a control-plane rebind is pending, or while any session is mid-teardown. |
| `runfree destroy [--force]` | Destroy the whole project runtime: session containers, volumes, the project's agent images, and orphans (see [Lifecycle](architecture.md#runtime-lifecycle)). Without `--force` it refuses on live sessions, running project containers no record or Compose claims, quarantined unreadable lifecycle records, an unreadable control-plane rebind journal, or a registry that cannot be enumerated. |
| `runfree sessions` | List active sessions plus interrupted or unverified recovery evidence for this project. The CONTAINER TTY column reports each session's heartbeat: `attached, served until <aliveUntil>`, or `attached, NOT served since <lastHeartbeatAt> (heartbeat retrying)`. It also compares the proxy's session files with this project's records, without changing either: a session whose owning host process can be proved neither alive nor dead is named, with `runfree destroy --force` as the remedy, and session files no record claims are named with `runfree up` as the remedy. |
| `runfree sessions --all` | List running sessions from every Runfree project on this machine, oldest first, with each one's project folder, the title its agent gave the conversation, and the terminal it was started in. Works from any folder and without Docker. See [Find and stop sessions](#find-and-stop-sessions). |
| `runfree sessions stop [session-id]` | Stop one running session from any folder. Without an ID, a terminal shows a picker. |
| `runfree resume` | Pick and resume interrupted Claude, Codex, Pi, or Antigravity CLI work for the current project. |
| `runfree resume --list` / `--json` | Inspect the current project's bounded recovery inventory offline without contacting Docker. |
| `runfree resume --all` | Include interrupted work from every Runfree project; composes with `--list` or `--json`. |
| `runfree resume --agent <agent>` | Include only one agent ID such as `claude`, `codex`, or `pi`; repeat the option to select a union. |
| `runfree status` | List containers, desired/effective runtime component identities and upgrade action, audit state, and the proxy's session files with, for each, either `served until <aliveUntil>` or `on disk, not served (<reason>)`. With approved [host services](#host-services), it also lists each one with its current listener and the host-service gateway state, and warns about drift. |
| `runfree resources` | List Runfree Docker resources for this project. |
| `runfree logs proxy` | Follow proxy logs. Use `--verbose` for sanitized allowed request metadata. |
| `runfree runtime reload-policy [--force]` | Restart the proxy, reload runtime policy, and sync proxy-managed tokens. Refuses under the same conditions as `runfree stop` unless `--force` is given. |
| `runfree runtime recover` | Resume a pending compatible proxy replacement (a control-plane rebind) with the approved policy. Refuses with `no proxy replacement is pending; use runfree up to prove the current runtime` when none is pending. |
| `runfree runtime recover --retry` | Same, and grant the pending replacement a new allowance (120 seconds, at most two proxy creations). Use it after `automatic allowance ended; sessions remain running` and after you repair the reported failure. See [architecture.md](architecture.md#runtime-lifecycle). |
| `runfree project-id` | Print the stable project id. |
| `runfree project-id --compose-name` | Print the Docker Compose project name. |

The agent commands run the agent's configured command and pass it no extra
arguments. An unknown flag, such as `runfree claude --resume`, is refused with
`Unknown argument` before any project or Docker work; use `runfree resume` to
resume a conversation.

### What the agent knows about the sandbox

The agent image holds a `runfree` skill that Claude Code, Codex, Pi, and
Antigravity find on their own. It tells the agent how network access works
here: what a proxy refusal looks like (most tools show it as a certificate
error for `blocked.invalid`), that a retry does not get past it, that tokens in its environment are placeholders, and how to ask you for access.

So when a host is refused, expect the agent to name the exact host, say what it
needs it for, and wait. Allow the host, then tell the agent:

```bash
runfree service enable node --read-only
runfree host add <host>
```

Use `service enable` when a [service](#services) covers the host, and
`host add` for a single host. Both apply to a running session, so the agent
continues in the same conversation.

The skill is information only. It grants nothing, holds no project policy,
credentials, or host paths, and an agent can ignore it. The file is root-owned
and read-only in the image.

### Find and stop sessions

```bash
runfree sessions --all
runfree sessions stop <session-id>
runfree sessions stop
```

`runfree sessions --all` reads only this machine's files. It does not show
whether an agent is working or waiting for you.

AGENT TITLE is the title the agent gave its own conversation. The agent
writes it, so treat it as a hint. It is `-` when there is none:

- Claude writes a title only after the conversation starts. After `/clear` or
  `/resume` inside a session, the title is still the first conversation's.
- For Codex, Runfree matches a conversation by its start time, and shows its
  title only when no other session of the project could have started it.
- Pi, Antigravity CLI, and shell sessions have none.

NAME is the session's Runfree name, which `runfree sessions rename` changes.
The STATE column says:

| State | Meaning |
| --- | --- |
| `running` | The `runfree` process that owns the session is running. |
| `stopping` | The session's cleanup has started. |
| `owner gone` | The `runfree` process ended without cleanup, so the container may still run. Run `runfree up` in that project to remove it. |
| `unproved` | Runfree cannot tell whether the owning process is running. |

A session from before a restart of the machine is not listed; its container
did not survive. Interrupted sessions are in `runfree resume --all`.

`runfree sessions stop` ends the agent, even in the middle of a task, and
returns when the session's cleanup is complete. Other sessions, and the
project's proxy, keep running. With an ID it does not ask first; the picker
does. It signals the owning `runfree` process only when it can prove that the
process is the one that started the session. For `owner gone` and `unproved`
it signals nothing, exits 1, and names the next step. A stopped interactive
session is kept as interrupted, so `runfree resume` can offer it.

### Resume

Bare `runfree resume`, on a terminal (stdin and stdout both TTYs), scans only
the current project. One strong terminal match to a Claude or Pi record
carrying an exact conversation id the host recorded when it started or
resumed that session asks one question, default "Resume it":

```text
◆ Interrupted in this terminal (14:02, 6 min ago):
│  "refactor proxy denial messages" — claude
│  ● Resume it
│  ○ Not now
│  ○ Forget it (don't ask again)
```

"Not now" leaves the record for the next `runfree resume`; "Forget it"
discards it immediately.

Any other case shows a picker, newest first after terminal matches; choosing
a row asks "Resume it" / "Forget it" / "Back". `--all` and `--project` show a
labelled picker, each row prefixed with its project name, that never asks the
one question. Without a TTY, or with `--list`, `runfree resume` only prints the
inventory table. Records with no record version are listed only by `--list`.

A Claude row takes its name from the conversation's own title, the one Claude
shows in its `/resume` list. A row from an earlier day shows the date. Claude
saves a conversation only after the first message, and `/clear` or `/resume`
moves the tab to another conversation. A Claude row whose conversation Claude
never saved is listed only by `--list`, and resuming it by ID is refused.

`runfree claude`, `runfree codex`, `runfree pi`, and `runfree antigravity` always start a fresh
session; resuming happens only through `runfree resume`. See [Interrupted
Session Recovery](architecture.md#interrupted-session-recovery).

### Headless runs

```bash
runfree --workspace ~/proj run claude --prompt-file task.md
runfree run claude --prompt-file task.md --credential github,gemini
runfree run claude --prompt-file task.md --mcp linear
runfree run claude --prompt-file task.md --timeout 30m
runfree run claude --prompt-file task.md --accept-denied-writes
runfree run codex --prompt-file task.md
runfree run pi --prompt-file task.md
```

`runfree run` runs one agent turn without a terminal: from launchd, a script,
or a detached tmux pane. It starts a normal per-session container
through the same admission path as `runfree claude`. The agent works on the
live project folder, and its results are the files it writes there.

Runfree sets each agent's headless mode and reads its JSON event stream to
decide the result:

| Agent | Mode Runfree adds | Final success |
| --- | --- | --- |
| `claude` | `-p --output-format stream-json --verbose` | the last `result` event has subtype `success` and `is_error: false` |
| `codex` | `exec --json -` | a `turn.completed` event, no `turn.failed` event, and no `error` event after the last `turn.completed` |
| `pi` | `--mode json -p` | the last `agent_end` event is not retried, and its last assistant message has stop reason `stop` |

Pi in JSON mode exits 0 even when its model request failed, so a Pi run with a
failed request ends unverified (1), not as success. Codex reports a reconnect
it recovered from as an `error` event; a `turn.completed` after it still counts
as success.

**A run ends when the agent exits, not when it reports its result.** A
background job the agent started, such as a dev server or a watcher, can keep
the agent running after its last event. When the agent's last output closes
its turn and the agent has not exited 30 seconds later, Runfree stops its
container through the stop routine. The events that close a turn are Claude's
`result`, Codex's `turn.completed` or `turn.failed`, and Pi's `agent_settled`.
Any output in those 30 seconds restarts the wait. The run keeps the result of
its final event: a final success exits 0. An exit status from 1 to 127 during
the stop is still the agent's own failure. `run.json` records
`stoppedAfterFinalEvent: true`, and the summary prints
`note: the agent did not exit after its final result, so Runfree stopped its container`.
`--timeout` still bounds a run that keeps writing output.

| Option | Use |
| --- | --- |
| `--prompt-file <file>` | Required. The prompt, given to the agent as its stdin. The path is resolved from the directory you run `runfree` in, not from `--workspace`. It must be a regular file, not a symlink, and at most 1 MiB. |
| `--credential <name>` | A credential the run may use: one name, or several separated by commas. Repeatable. Without it the run uses none. |
| `--mcp <name>` | An MCP server the run may use, with its credential: one name, or several separated by commas. Repeatable. Without it the run uses none. |
| `--timeout <duration>` | Stop the run after this long, from `1s` to `24h` (for example `30m` or `2h`). The run exits 67. |
| `--accept-denied-writes` | Exit 0 even if the proxy denied writes that would ask for approval. Without it, a run that succeeds with denied writes exits 68. |
| `--verbose`, `-v` | Print extra startup diagnostics. |

The agent gets no other arguments: Runfree sets the agent's command line, and
an unknown flag or a word after `--` is a usage error (64). Runfree copies the
prompt into the project inbox, the session entry opens the copy as the agent's
stdin, and the run deletes the copy when it ends. The prompt is never part of
the agent's command line. The container has no TTY and no open stdin, so no
keystroke from a terminal reaches the agent.

A run never prompts. A step that needs an answer refuses instead (exit 65):
new authority that `runfree policy approve` or `runfree control approve` must
approve, a service review, and a host credential source that may ask a person
or that cannot be read.

**A run uses only the credentials you name.** Without `--credential`, a run
uses none of the project's credentials, also when the policy marks one as
required. Name the ones the prompt needs:

```bash
runfree run claude --prompt-file task.md --credential github --credential gemini
```

- The names are the ones `runfree credential status` lists. A
  service's OAuth values are credentials too, so a prompt that uses such a
  service needs their names. An MCP server's header token comes with `--mcp`. An agent's own login (Claude,
  Codex) is not one of them. A Pi run that uses a service for its model needs
  that service's credential.
- Runfree does not check or read the source of a credential that is left out,
  so a source that may ask does not refuse the run.
- The proxy uses only the named credentials for the run's session, even when
  it holds others for an interactive session of the project. A request that
  needs another one gets a 403 that names the flag to add. A credential that allows anonymous requests, such as a public
  git read, goes out without the token. For a service with several OAuth
  values, name all of them.
- When credentials are left out, the run prints one line before the launch:
  `credentials: none (not used: gemini, github; add --credential <name>)`.
  `run.json` records the selection under `credentials`.
- A name that is not a valid credential name is a usage error (64). A name the
  effective policy does not have refuses the run (65) and lists the names it
  has.

**A run uses only the MCP servers you name.** Without `--mcp`, a run uses
none of the project's MCP servers. Name the ones the prompt needs:

```bash
runfree run claude --prompt-file task.md --mcp linear,docs
```

- The names are the ones `runfree mcp list` shows for that agent. A server
  that the agent does not have, or a project server that is not enabled,
  refuses the run (65).
- The agent starts with only the named servers. Runfree does this with launch
  arguments, so an interactive session of the project keeps its full list.
- The proxy refuses the other remote servers for the run's session, and their
  stored logins too. The 403 names the flag to add.
- Naming a server also selects the credential that the proxy adds for it.
  You do not need `--credential` for that one.
- A local server (stdio or loopback) runs inside the container and does not
  pass the proxy. Runfree leaves it out of the agent's list, but nothing stops
  the agent from starting the same program itself.
- When servers are left out, the run prints one line before the launch:
  `MCP servers: none (not used: docs, linear; add --mcp <name>)`. `run.json`
  records the selection under `mcpServers`.

Up to 0.8.0 a run used every credential and MCP server of the project. A
scheduled run from that time needs `--credential` and `--mcp` for the ones its
prompt uses.

**Credential sources that may ask are refused.** A run reads only sources
that cannot ask a person: environment variables, and `op://` references or
`jwt` and `google-service-account` keys read through a
[1Password connection source](#1password-connection-sources) (`--via`). It
refuses a binding that reads 1Password through the desktop app, a signing
key read through the app, and every command source: a timeout can end the
wait, but it cannot stop a dialog. A host `OP_SERVICE_ACCOUNT_TOKEN` changes
nothing; only a binding's `--via` counts.

- After the run lock and the run record, and before the prompt copy, Docker,
  or any credential read, `run` checks the binding of every credential you
  named. It checks
  again right after the launch selects the effective policy generation it
  will run on, still before the prompt copy and Docker. Each binding that
  may ask prints one refusal with the fix, and the run exits 65. When no
  binding may ask, each check then reads the login of each connection source
  the bindings use and checks it once with 1Password (`op whoami` with the
  service account only). A locked login Keychain exits 65 before any
  Keychain read, with the fix to unlock it. Another login that cannot be
  read, or a login that 1Password refuses, exits 65 with
  `runfree credential source login <name>`; a check that cannot finish (no
  answer, a network failure) exits 65 with no fix.
  With one connection source named `automation`, a binding refusal reads:

  ```text
  runfree error: run refused (65): github uses the 1Password app, which may ask
      fix: runfree credential set-source github --from-1password op://<vault>/<item>/<field> --via automation --replace-source
  runfree error: the headless run did not start
  ```

  With no connection source yet, the refusal first names
  `runfree credential source 1password <connection>`; with several, it lists
  them. A service binding's fix uses `runfree service enable`, a command
  source also gets an `--from-env` fix, and an MCP server binding's fix is an
  environment variable source.
- The same rule holds inside the run for every read: startup, the warm-launch
  fallback, signing-key reads, and the run's credential watcher. A read that
  may ask fails before its provider starts, and the run's sync fails (65).
  That failure is a short failure, so it never removes a value that an
  interactive session in the same project holds. A Keychain or 1Password
  failure after the checks is short too: the proxy keeps its value, so a
  screen lock does not stop a run that started.
- `runfree credential status` shows, for each configured binding, whether a
  run can read it (`runfree run: reads without asking` or the reason it is
  refused).

**Writes that would ask are denied, not held.** A headless session has no
approver, so the proxy denies an `ask` write at once. Interactive sessions in
the same project still ask. Before the launch, `run` checks what could ask,
prints one warning with the counts, and records the full list in `run.json`
under `askExposure`:

- allowed hosts that follow the default write action (`ask` unless the project
  sets `writeApproval`), and hosts whose own write rule is `ask`;
- MCP endpoints, or their tools, whose rule is `ask`. The proxy applies an MCP
  rule by endpoint, so a server from either agent's config counts;
- MCP methods that are not classified, while any MCP server is configured.

The run starts either way. The check is an early warning; the proxy enforces
the denial even if a rule changes to `ask` during the run. Each denied write is
counted. A run that would succeed with any denied write exits 68, unless you
pass `--accept-denied-writes`. To let a host's writes through in headless runs,
set `runfree host rules <host> --write allow` (or
`runfree mcp rules claude my-server --write allow` for an MCP server); to
silence one, set `--write deny`. Both settings apply to interactive sessions
too.

Some authority does not pass write approval: [host services](#host-services),
mediated OAuth exchanges, and STDIO or loopback MCP servers. A run allows them
and lists them in `run.json` under `uncheckedAuthority`.

One run at a time per project. Each run takes a project run lock first; a
second run exits 66 and does nothing. Interactive sessions do not take the
lock. If the stop of a run's container could not be confirmed, the lock stays
until that container is gone. The next run reclaims the lock when its holder
is dead and its container is proven gone; find the session with
`runfree sessions` and remove it with `runfree stop`.

A timeout, SIGINT, SIGTERM, the stop after a final event, a failure after the
launch, and a normal end all take the same stop routine: revoke the session, stop its container, delete the
prompt copy, finish the run record, and release the lock if the stop was
confirmed. A second signal only shortens the container stop.

| Exit code | Meaning |
| --- | --- |
| 0 | Success: the agent reported a final success, and it exited 0 or Runfree stopped it after that event. |
| 1–63 | The agent failed (its own code; a code above 63 becomes 1), or the result is unverified (1): no final success, a lost status, an incomplete output stream, or denied writes that could not be counted. |
| 64 | Usage error: a bad flag, agent, timeout, credential or MCP server name, or prompt file. Nothing was started. |
| 65 | Refused before the launch: an invalid project config or network policy, approval, service review, login, a `--credential` name the policy does not have, an `--mcp` name the agent does not have, or a credential source that may ask or cannot be read. |
| 66 | Skipped: another run holds the project lock. |
| 67 | Timeout or signal, whatever the agent returned. |
| 68 | The agent succeeded, but writes were denied and `--accept-denied-writes` was not given. |

Each run keeps a record on the host only, in the project's state directory
(by default `~/.local/state/runfree/projects/<project-hash>/runs/<run-id>/`).
No session can read it, and Runfree writes nothing into the project tree. To
get a summary file in the project, ask for one in the prompt. The newest 200
records are kept; older ones are removed when a run starts, so a scheduler
that is refused every minute cannot fill the state directory.

```text
runs/<run-id>/
  transcript.jsonl   the agent's raw stdout
  stderr.log         the agent's and Runfree's stderr
  result.md          the agent's final message
  run.json           agent, agentStatus, outcome, exitCode, times, teardown,
                     credentials, mcpServers, headlessDenials,
                     uncheckedAuthority,
                     stoppedAfterFinalEvent
```

When the run ends, it prints the final message, any warning (for example
`warning: 2 writes were denied (headless)`), and the record path to stdout, so
a scheduler's log shows them. A run does not need tmux:
`tail -f <record>/transcript.jsonl` follows its progress. An expired agent
login shows as a failure or an unverified result, never as success.
`runfree resume` never offers a headless run's conversation. Runfree keeps a
headless run's host session record, even after a success, so a Codex run's
conversation is never matched to an interactive session that overlapped it;
the next `runfree run` in the project deletes records older than 7 days.

#### Scheduling on macOS

Use a launchd `LaunchAgent`, which runs in your GUI login session. cron is not
supported: a cron job has no login keychain and no 1Password session, and it
may not find the Docker Desktop socket. A run reads 1Password only through a
[connection source](#1password-connection-sources), so it never waits on a
locked desktop app or a Touch ID prompt; a source that may ask or cannot be
read refuses the run (65). Save this as
`~/Library/LaunchAgents/com.example.runfree-nightly.plist`, with your own
paths:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.example.runfree-nightly</string>
  <key>ProgramArguments</key>
  <array>
    <string>/opt/homebrew/bin/runfree</string>
    <string>--workspace</string>
    <string>/Users/me/proj</string>
    <string>run</string>
    <string>claude</string>
    <string>--prompt-file</string>
    <string>/Users/me/prompts/nightly.md</string>
    <string>--timeout</string>
    <string>30m</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>
  </dict>
  <key>StartCalendarInterval</key>
  <dict>
    <key>Hour</key>
    <integer>3</integer>
    <key>Minute</key>
    <integer>0</integer>
  </dict>
  <key>StandardOutPath</key>
  <string>/Users/me/Library/Logs/runfree-nightly.log</string>
  <key>StandardErrorPath</key>
  <string>/Users/me/Library/Logs/runfree-nightly.log</string>
</dict>
</plist>
```

Load it, and start it once to test it:

```bash
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.example.runfree-nightly.plist
launchctl kickstart gui/$(id -u)/com.example.runfree-nightly
```

Docker Desktop must be running. Give the prompt file an absolute path, because
launchd does not start the job in your project folder.

**Start nothing that the agent can change.** The agent can write the project
folder, so a file there can be changed by one run before the next run
starts. A scheduler runs on the host, outside the sandbox, and Runfree cannot
check what it starts. These rules apply to every scheduler (launchd, a
systemd timer, or a wrapper script):

- Give the absolute path of the installed `runfree` binary. Do not run it
  through a shell such as `zsh -lc`, which finds the binary on your login
  `PATH`.
- Set `PATH` in the job to system and package-manager folders only. Do not
  include `.`, a relative folder, or a folder in the project.
- Do not make the project folder the working folder of the job. Use
  `--workspace` to select the project.
- Keep the prompt file outside the project, or a run can change the prompt
  of later runs.

## Network Policy

Runfree policy is exact-host based. There are no wildcard hosts.

`.runfree/network-policy.json` is writable desired policy, version 2, 3, or 4.
Runfree writes the lowest version that holds the content:

- Version 4: a service entry has request rule settings
  (`services.<id>.selection.hostRules`, written by `host rules` on a service
  host).
- Version 3: a credential destination with the `basic` scheme, a `username`,
  or a `protocol` scope, or two destinations for one host and header within
  the direct `tokens` or within one service entry.
- Version 2: everything else.

A file that declares a lower version than its content needs is refused with
the fields named. Older releases refuse a newer version: releases that read
only version 2 say `version must be 2`, and releases that read versions 2 and
3 say `version must be one of: 2, 3`. Editing the file does
not change a running proxy or authorize the next start. Runfree captures it
while project agents are quiesced, compares it with host-owned approvals, and
compiles an immutable effective policy generation only after exact approval.

When a command changes the file, Runfree writes it indented, with fields in
a fixed order, and `.runfree/network-policy.local.json` the same way. Equal
policies give equal bytes, so a one-host change shows as a few changed lines
in a diff. Formatting does not affect approval: digests and checks read the
parsed policy, never its bytes, so a file you reformat by hand needs no new
approval for the same content.

### Review and activate desired policy

```bash
runfree policy status
runfree policy status --json
runfree policy diff --project
runfree policy diff --local --json
runfree policy review --project
runfree policy explain api.github.com
runfree policy approve --project
runfree policy approve --project --subject-digest sha256:...
runfree control approve runtime-isolation --subject-digest sha256:...
runfree policy use-approved
```

Interactive approval shows the canonical subject before confirmation.
Non-interactive approval requires the full exact subject digest. `--yes`, short
digests, approval-set digests, control-generation digests, and policy-generation
digests are not approval substitutes.

`policy status` only reads. It approves and selects nothing, and it also works
beside live sessions. `--json` prints these fields:

| Field | Meaning |
| --- | --- |
| `layers.project`, `layers.local`, `layers.runtime`, `layers.image` | One object per layer, with the fields below. |
| `state` | `approved`; `pending` (the file differs from what was approved, or was never approved); `invalid` (the file cannot be read as a policy); `absent` (the project has no such layer); or `unknown` (another Runfree command holds the project lock; try again). |
| `desiredDigest`, `approvedDigest` | The file's digest and the approved digest, or `null`. |
| `selected` | `true` when the approved content is in the selected effective policy generation. |
| `error` | Why the layer is `invalid`. |
| `approvalRecord` | The state of the saved approvals: `valid`, `missing`, or why they cannot be used. |
| `selectedGeneration` | The selected effective policy generation, or `null`. |
| `proxy.running` | Whether the proxy runs; `null` when Docker could not say. |
| `proxy.live` | `true` when the running proxy and its firewall both report the selected effective policy generation. |
| `proxy.requestProxyGeneration`, `proxy.firewallGeneration` | The effective policy generation each one reports, or `null`. |
| `problems` | Errors that kept a part from being read: `desired`, `approvals`, `effective`. |

`policy diff`, `policy review`, and `policy approve` still refuse while a
session runs. So `policy status` shows an agent's edit at once, but you can
approve it only after the session ends.

### Apply a whole project policy from a file

```bash
runfree policy apply --from-file <file>
runfree policy apply --from-file <file> --json
```

`policy apply` replaces the whole project layer with what the file says, in
one change: one write, one approval, one activation. If any entry is refused,
nothing changes. **What the file leaves out is removed**, including services
such as `agent-claude` or `github`, so list every service and host you want to
keep. The result names everything that was removed.

```json
{
  "version": 1,
  "services": {
    "github": { "hostRules": { "github.com": { "gitPush": "deny" } } },
    "node": { "writeMode": "read-only", "skippedHosts": [] }
  },
  "hosts": {
    "pypi.org": {},
    "api.example.com": { "rules": { "methods": ["GET"], "pathPrefixes": ["/v1"] } }
  }
}
```

- `services` and `hosts` are both required. `{}` removes every entry.
- A service takes `writeMode` (`read-only` or `allow-write`), `skippedHosts`,
  and `hostRules`. Each is optional, and leaving one out resets it.
- A rule takes `methods`, `pathPrefixes`, `writeAction` (`allow`, `ask`, or
  `deny`), and `gitPush` (only `"deny"`). Set the rule for a service's host
  under that service, not under `hosts`.
- A listed service moves to this CLI's current definition, as
  `service enable` does.
- The file cannot name credentials, host services, or the project's default
  write action. They stay as they are, and `kept` lists them. So do the
  fields of an older direct rule that only classify requests, such as
  `graphql`.
- A service keeps its credential source. An OAuth service that has none is
  refused: run `runfree service enable <id>` for it once.
- The command never edits the checkout-local layer. It warns when that layer
  still allows something you removed.

The file must be outside the project directory, outside Runfree's state
directory, and outside the shared Git directory of a linked worktree, because
the agent can write those. It must be a regular file with one link, at most
1 MiB.

The command is safe to run again with the same file. It activates again each
time, so a second run also completes a change that the proxy did not take up.

| `outcome` | Exit status | Meaning |
| --- | --- | --- |
| `live` | 0 | The running proxy uses the policy. |
| `saved` | 0 | Approved, and used from the next start: no proxy runs, or the startup approvals are not complete (`reason` says so). |
| `not-applied` | 2 | Approved, but the running proxy does not use it. `error.message` says why. Run the command again. |
| `refused` | 1 | Nothing changed. `error.code` says why. |
| `failed` | 1 | The change failed and undoing it failed too. Check `runfree policy status`. |

Except for `refused` and `failed`, the JSON also holds `changed`,
`projectDigest`, `services` and `hosts` (each with `added`, `updated`, and
`removed`), `kept`, `notices`, and `warnings`. `live` and `saved` add
`generation`, the effective policy generation, or `null`.

| `error.code` | Cause |
| --- | --- |
| `input-location` | The file is in a place that the agent can write. |
| `invalid-input` | The file is missing, malformed, or does not give a usable policy. |
| `unknown-service` | No service has that id. |
| `credential-required` | An OAuth service has no credential source. |
| `policy-drift` | The project policy file was changed outside Runfree, before or during the command. Review it with `runfree policy status` and `runfree policy diff --project`. |
| `policy-unreadable` | A desired policy file is not a valid policy. |
| `approval-missing`, `approval-unusable` | The project layer has no approval, or the saved approvals cannot be used. |
| `busy` | Another Runfree command is changing this project. Try again. |
| `not-applied`, `rollback-failed` | See `not-applied` and `failed` above. |
| `refused`, `failed` | Any other refusal or error; read the message. |

### Manage hosts

```bash
runfree host add <host>
runfree host add <host> --local
runfree host add api.github.com --read-only
runfree host rules api.example.com --method GET --method POST --request-path-prefix /v1/
runfree host rules github.com --deny-git-push
runfree host remove <host>
runfree host list
runfree host explain <host>
runfree host rules <host>
runfree host rules <host> --write allow|ask|deny
runfree host rules <host> --clear
```

`--read-only` is shorthand for `GET`, `HEAD`, and `OPTIONS`. `host rules --write` sets the action for write-class requests to that host.

Some APIs send reads as `POST`, such as a query endpoint. To keep such an API
read-only without an approval prompt per request, allow only `GET` and `POST`
under the API paths, and let those requests through:

```bash
runfree host rules api.example.com --method GET --method POST \
  --request-path-prefix /v1 --write allow
```

Use this only when every `POST` under the prefixes is a read. The proxy
refuses every other method on the host, and on a method-ruled host it strips
the `X-HTTP-Method-Override`, `X-HTTP-Method`, and `X-Method-Override`
headers. A prefix matches the path itself or a path below it, so `/v1batch` is
outside `/v1`. Keep an endpoint whose body carries other requests, such as a
`/batch` endpoint, outside the prefixes: its inner requests use the outer
credential. The proxy does not strip a method override in the query string or
the body, so also bind a read-only credential where the provider offers one.
On a host with path prefixes the proxy refuses an encoded `/` (`%2F`) in the
path, so an endpoint that puts an encoded identifier containing `/` in the
path is refused under such a rule. `runfree service explain <id>` lists a
service's own setup steps.

`host add` and `host rules` with request-rule flags change only the fields
those flags set. The other fields of the host's rule stay. A field you give
again replaces that field: a new `--method` list replaces the old list.
`--clear` removes the whole rule; there is no way to remove one field.

A host that an enabled service allows gets its rule from that service. On
such a host, `host rules` stores your setting with the service, in
`services.<id>.selection.hostRules`. The enforced rule is the service's rule
with your fields laid over it. `service disable` removes your setting with the
service. Only the permission fields can be set (`--method`,
`--request-path-prefix`, `--read-only`, `--deny-git-push`, `--write`). The
service's own classification fields, such as GraphQL endpoints and read path
prefixes, stay. If the service sets the methods or path prefixes (an OAuth
token endpoint), your setting can only narrow them. `--deny-git-push` is
accepted only on a host where the service has git handling (such as
`github.com`); elsewhere use `--method` or `--write deny`.

A `--write` setting on one host outranks the service's write mode
(`--read-only` or `--allow-write`) for that host. If your setting is weaker
than the write mode, for example `--write allow` under a `--read-only`
service, `service enable`, `service configure`, and `service diff --apply`
warn and name `runfree host rules <host> --clear --service <id>`.

- Run `host rules` in the layer that holds the service entry: with `--local`
  for a checkout-local service, without it for a project service.
- If two services allow the host, name the owner with `--service <id>`. A
  refusal prints your command again with `--service <id>` (and `--local`
  where needed). Without set flags, `--service <id>` must name a service that
  allows the host.
- A checkout-local `service enable <id> --local` replaces the project entry
  of the same id, so the project entry's `host rules` settings stop applying.
  The command warns and names the hosts.
- `host add <host>` with rule flags on a service host is refused. Add the host
  without rule flags, then use `host rules`.
- `host remove` on a host that only a service allows is refused. The message
  names `service disable <id>`, and `service enable <id> --skip-host <host>`
  when the service can skip that host.
- An older policy can hold a direct rule on a host where a service also sets
  a rule. The direct rule replaces the service's whole rule. A set on such a
  host is refused and names `runfree host rules <host> --clear`. The first
  `--clear` removes the direct rule; a second `--clear` removes your service
  setting.

`host rules <host>` without flags prints the enforced rule and who owns it:

```text
scope: project
github.com: methods=all pathPrefixes=all gitPush=deny
owner: service github (project)
  service rule: gitPush=write
  your setting: gitPush=deny
```

The owner is `service <id> (<layer>)`, `direct (<layer>)`, or `none`. A set or
`--clear` prints the owner and the enforced rule `before:` and `after:` the
change.

`--local` writes the checkout-local ignored desired layer; project scope is the
default.

### Audit network discovery

```bash
runfree up --audit-network
runfree up --audit-network=30m
runfree audit status
runfree audit report
runfree audit report --json
runfree audit off
```

Audit mode is for trusted onboarding. It permits and logs non-allowlisted HTTPS hosts for a bounded window, then you explicitly apply only the hosts you trust.

### Diagnose denials

```bash
runfree doctor
runfree doctor --tail 500
runfree doctor --post-failure
runfree doctor --json
```

`doctor` summarizes structured proxy denial events and suggests exact host add or rule-widening commands.

The text form names the five latest hosts. `--json` lists every distinct
refusal in the log lines it reads, most recent first:

| Field | Meaning |
| --- | --- |
| `log.tail`, `log.lines` | The line limit (`--tail`) and the lines read. |
| `log.truncated` | `true` when the limit was reached, so older lines may exist. Use a larger `--tail`. |
| `suppressed` | How many denials the proxy counted in summary lines and did not log one by one. |
| `unreadableHosts` | Denied requests whose hostname is not a valid hostname. They are counted and never printed. |
| `refusals[].host` | The hostname. |
| `refusals[].status` | `missing` (not allowed), `allowlisted` (allowed now), `request-shape` (a host rule refused the request), `request-body`, `oauth-endpoint`, or `host-service`. |
| `refusals[].reason` | The proxy's reason code. |
| `refusals[].method`, `refusals[].port` | The method for `request-shape`, and the port for `host-service`, where known. |
| `refusals[].count`, `refusals[].suppressed` | How many requests, and how many of them come from summary lines. |
| `refusals[].lastSeen` | The time of the last one, or `null`. |
| `protocolDenials[]` | `reason` and `count` for refusals with no host. |

Counts are minimums: the proxy drops a pending summary when its policy
changes. Logs that cannot be read give the code `logs-unavailable`.

## Host Services

```bash
runfree host-service add <name> --port <port>
runfree host-service add <name> --port <port> --local
runfree host-service remove <name>
runfree host-service list
runfree host-service list --repair
```

A host service lets the agent reach a TCP service that runs on the host's
loopback (`127.0.0.1:<port>`): a local dev server, a database, a model server,
a device or simulator bridge, or any other service you run on the host. Clients
in the agent use it unmodified at `127.0.0.1:<port>`, even when they ignore
proxy settings.

Start the service on the host listening on `127.0.0.1:<port>` or
`*:<port>`, approve it, then start a new session. For example, with a dev
server on the host at `127.0.0.1:3000`:

```bash
runfree host-service add devserver --port 3000
runfree claude
# inside the session
curl http://127.0.0.1:3000/
```

Install the client tool in the agent the usual way: allow its package hosts
with `runfree host add`, or build it into the project image
(`.runfree/image/Dockerfile`).

### Host service examples

**iOS Simulator with `idb`.** Run `idb_companion` on the Mac and drive it
from the unmodified `idb` client in the agent:

```bash
# on the host
xcrun simctl list devices booted                 # find the simulator UDID
idb_companion --udid <UDID> --grpc-port 10882
runfree host-service add idb --port 10882
```

```bash
# inside a new session (the agent needs the fb-idb client installed)
idb connect 127.0.0.1 10882
idb list-targets
idb screenshot screen.png
```

`idb_companion` gives full simulator control: install, launch, UI actions,
and file push and pull. Approving it gives every session in the project that
control.

**A database on the host.** A database installed natively on the host (not in
a Docker container, whose published port `add` refuses) works the same way:

```bash
runfree host-service add postgres --port 5432
# inside a new session
psql -h 127.0.0.1 -p 5432 -U <user> <database>
```

- `add` writes a `hostServices` entry to the desired policy (`--local` for the
  checkout-local layer) and approves it. The name matches
  `[a-z][a-z0-9-]{0,62}`; the agent-facing name is
  `<name>.runfree.internal`, which the agent never needs to use. A policy
  holds at most 64 host services. A name may be approved in only one layer,
  and a port may appear only once across the project and checkout-local
  layers.
- Before any policy write, `add` refuses these ports: 2375 and 2376 (Docker
  Engine), 3128, 5901 (Runfree's VNC default), and 47100–48099 (Runfree's MCP
  callback block). It refuses a Docker backend other than Docker Desktop or a
  local Docker Engine on Linux (see [Host services on Linux](#host-services-on-linux)).
  On every backend it refuses a port a container publishes (`docker ps`), as
  "published by a container", and refuses when `docker ps` fails. It then
  checks who listens (`lsof` on macOS, `/proc` on Linux) and refuses a port
  with no visible listener or with any listener owned by Docker Desktop
  (`com.docker.*`, a published container port). The output names the process
  and pid you approved.
- A service added while a session runs appears in the next session.
  `remove` cuts open connections in every session and reports `live now` once
  the proxy and the firewall have both cut it. A port the in-session relay
  cannot bind is skipped with a warning.
- An unapproved host-service connection is refused; the refusal and
  `runfree doctor` may suggest `runfree host-service add <name> --port <port>`,
  labelled as requested by the agent. Check it before you run it.
- `list` prints the effective host services and who listens on each port now.
  `runfree status` and each launch repeat that check and warn when the
  listener is gone, changed, or owned by Docker Desktop, and, from one
  `docker ps` read, when a container now publishes the port ("published by a
  container (docker ps)"). A failed `docker ps` is one warning. `status` also
  prints the gateway state:
  `host-service gateway: <ip>`, `host-service gateway: unavailable (<reason>)`,
  `host-service gateway: unknown (proxy not running)` with no warning when the
  proxy is stopped, or `host-service gateway: unknown` with a warning when the
  proxy's gateway status cannot be read or is malformed. These lines never change the exit code.
- `runfree forward` and `runfree vnc` in other projects refuse an approved
  port; `runfree host-service list --repair` rebuilds a corrupt port registry
  (see [troubleshooting.md](troubleshooting.md#a-host-service-is-refused-or-unreachable)).
- The tunnel is opaque: no request rules, write approval, or credential
  injection apply, and the host service's own authentication is the only
  check on what the agent does there. Access is per project. See
  [Residual Risks](security.md#residual-risks).
- If the host gateway address changes, host services stay refused until
  `runfree rebuild`, and `runfree logs proxy` shows
  `proxy: host-service splices cut: <count>; reason: <reason>`.

### Host services on Linux

On Linux with a local Docker Engine (rootful, on a unix socket), host
services work the same way: start the service on `127.0.0.1:<port>`, run
`runfree host-service add`, start a new session. Runfree adds one container,
the host relay (`runfree-<project id>-host-relay`), which forwards from the
Docker gateway address to the host's `127.0.0.1:<port>` and accepts
connections only from the project's proxy. `runfree up`, `down`, `destroy`,
and `rebuild` manage it; `docker logs runfree-<project id>-host-relay` shows
which ports it relays. Docker Desktop needs no relay, and none runs there.

- `add` refuses a port below `net.ipv4.ip_unprivileged_port_start` (usually
  1024), because the relay runs without root or added capabilities. Use a
  higher port, or lower the sysctl on the host.
- `add` refuses a port a container publishes (`docker ps`) as "published by
  a container", as on Docker Desktop. `docker ps` is the published-port check
  on every backend: a published port's host socket belongs to root's
  `docker-proxy`, which the listener check cannot see, or to no process at all
  without the userland proxy. `status` and launches warn the same way when a
  container publishes an approved port later.
- A listener owned by root or another user is refused as "no visible
  listener"; the reason names the socket's uid. A listener whose full process
  name (its executable, else its first command-line argument) cannot be read
  makes the listener check unavailable, and `add` refuses.
- If the relay is missing, stopped, or not in its exact shape, `runfree up`
  and session launches refuse with a `host relay` topology issue; `runfree
  rebuild` recreates it.
- A service on `0.0.0.0:<port>` is reached directly, without the relay. While
  the relay holds `<gateway>:<port>`, a new wildcard bind of that port fails;
  `runfree status` then names a socket owned by uid 65534 on the gateway
  address.
- A host firewall that drops incoming traffic by default (ufw, firewalld) must
  allow the proxy's egress network to reach the Docker gateway address, or host
  services time out.
- A newly added port can refuse connections for a moment while the relay
  binds it; retry.
- A host service that is not listening is reported differently per backend.
  On Docker Desktop the proxy refuses the agent's CONNECT before any byte
  (`host-service-unavailable`, and `runfree doctor` names it). On Linux the
  relay accepts the proxy's connection and only then finds `127.0.0.1:<port>`
  closed, so the agent sees a connection that opens and closes at once, and no
  denial is logged; `docker logs runfree-<project id>-host-relay` shows the
  refused dial.
- Rootless Docker, OrbStack, Colima, and remote daemons (a Docker Desktop
  reached over TCP or SSH included) refuse `add` with "host services need
  Docker Desktop or a local Docker Engine on Linux".

## Credentials

Real credential values should stay host-side or proxy-side. Agent environment variables may contain placeholders only.

### Host-owned sources

A named source is a reusable host-side way to resolve a credential value.

```bash
runfree credential source add github-cli -- gh auth token
runfree credential source add op-token -- op read op://vault/item/credential
runfree credential source add jwt appstore \
  --alg ES256 \
  --private-key-from-1password op://vault/appstore/key \
  --claim iss=ISSUER_ID \
  --ttl 19m
runfree credential source add google-service-account gsc \
  --key-json-from-1password op://vault/gsc-sa/credential.json \
  --scope https://www.googleapis.com/auth/webmasters.readonly
runfree credential source list
runfree credential source show github-cli
runfree credential source show appstore --show-refs
runfree credential source remove github-cli
```

Everything after `--` in `credential source add <name> -- <command>` is source command argv, not Runfree options.

A `jwt` source signs a JWT on the host each time the credential is read. The
proxy gets only the signed token; the private key stays in 1Password, and the
source registry records its `op://` reference, never the key.
`credential source show` prints `1password` for the key, and
`--show-refs` prints the reference too.

- `--alg` is required and must be `ES256`. `--private-key-from-1password`
  takes the `op://` reference of the PEM private key.
- `--claim key=value` and `--header key=value` are repeatable and add string
  claims and header fields. Runfree generates the `alg` header and the `iat`
  and `exp` claims, and refuses them as flags; `typ` defaults to `JWT`.
- `--ttl` is required and sets `exp` to the signing time plus the TTL. A
  binding without `--refresh-every` refreshes one minute before the token
  expires, and an explicit `--refresh-every` must be shorter than the TTL.
- `add` reads the key once and signs a test token; a key that cannot sign is
  refused before the source is saved. `credential sync --watch` keeps the
  parsed key in memory while it runs and signs each refresh with it;
  `--no-cache-source-secrets` reads 1Password for every signature instead.

A `google-service-account` source signs a Google self-signed RS256 JWT on the
host. The key JSON stays in 1Password: a one-shot sync reads it for its
signature, and `credential sync --watch` keeps the parsed key in memory for at
most its [cache time](#1password-cache-time) and signs each refresh with it (see below). The CLI never stores
the key JSON, the private key, or the key id on disk; the proxy gets only the
signed JWT. A service that uses one lists its setup in
`runfree service explain <id>`.

- `--scope` is required and repeatable. Only the scopes that
  `runfree credential source add --help` lists are accepted.
- `--ttl` is the JWT lifetime, from `5m` to `60m`; the default is `55m`. A
  binding without `--refresh-every` refreshes one minute before the JWT
  expires (every `54m` at the default), and an explicit `--refresh-every`
  must be shorter than the TTL.
- `add` reads the key JSON once to check it and to sign a test JWT. It refuses
  a key that is not a service-account key, not RSA, shorter than 2048 bits, or
  encrypted, and refuses a `universe_domain` other than `googleapis.com`. The
  refusal names the field and never prints the key.
- The source pins the key's `client_email`. A key JSON for another service
  account fails every later sync until you rerun the same `add` command with
  `--replace-source`, which pins the new account.
- `credential sync --watch` keeps the parsed key in memory for at most the
  binding's cache time (24 hours by default), then reads 1Password again. It
  stops using a key removed from 1Password within that time plus one TTL. To
  stop a key at once, delete it in Google Cloud IAM.
- The service account needs no Google Cloud IAM roles. Its access comes from
  the account being a user in the Google product the service calls.

#### 1Password connection sources

A `1password` connection source logs in to 1Password with a service account,
so a read never asks a person: no desktop-app unlock, no Touch ID, no
approval dialog. A [headless run](#headless-runs) reads 1Password only
through a connection. Connection sources need macOS: the login lives in the
macOS login Keychain, and every other platform refuses them.

```bash
runfree credential source 1password automation
pbpaste | runfree credential source 1password automation --token-stdin
runfree credential source show automation
runfree credential source check automation
runfree credential source login automation
runfree credential source remove automation
```

- `credential source 1password <name>` asks for the service account token
  with hidden input, or reads it from stdin with `--token-stdin`. Without a
  terminal and without `--token-stdin`, it refuses. The token is never a
  command-line argument.
- It checks the token with 1Password before it saves anything: the login
  must be a service account, and it must read at least one vault. It prints
  the vaults the account can read.
- The token goes into the macOS login Keychain as a generic password with
  service `runfree.credential-source` and the source name as its account.
  The item trusts `/usr/bin/security`, so reads never ask; any process that
  runs as your macOS user can read the token with `security` without a
  prompt. The source registry records only that item name, never the token.
- On each read, Runfree reads the token from the Keychain and gives it only
  to the `op` process, as `OP_SERVICE_ACCOUNT_TOKEN`, with biometric
  unlock, desktop-app settings, and the `op` cache turned off
  (`OP_BIOMETRIC_UNLOCK_ENABLED`, `OP_LOAD_DESKTOP_APP_SETTINGS`, and
  `OP_CACHE` set to `false`). Without them, `op` started by launchd makes
  macOS ask for access to another app's data at every start. That process gets only `PATH`, `HOME`, `USER`,
  and `LOGNAME` from the host, with project paths and `node_modules/.bin`
  entries removed, and no other `OP_*` variable. It runs in Runfree's host
  config directory, not in the project. The token never reaches the
  project, the agent, the proxy, a log, a message, or a run record.
- A service account reads only the vaults it was granted. It cannot read a
  personal vault such as Private, so put the items a run needs in a shared
  vault and grant the service account that vault.
- An existing name is refused. `credential source login <name>` replaces
  the stored token. It checks the new token with 1Password first, so a
  rejected token leaves the old login in place. Then it deletes the old
  Keychain item and adds a new one with the same name and the same trust in
  `/usr/bin/security`. It does not update the item in place: an update that
  sets which apps the item trusts makes macOS ask "security wants to change
  access permissions". If the Keychain refuses the delete, nothing changes.
  If the add fails after the delete, the source has no login: the message
  says so, and `runfree credential source login <name>` again restores it.
  The source and its bindings stay in place. Bindings that read through the
  source keep working with the new login.
- `credential source 1password <name>` also deletes a Keychain item left
  with that name (for example, from a save that stopped before the registry
  write), then adds the new one.
- `credential source check <name>` reads the stored login and asks
  1Password which vaults it can read. It prints the fix
  (`runfree credential source login <name>`) when the login is missing,
  unreadable, or refused. It applies only to connection sources.
- `credential source remove <name>` refuses while a binding uses the
  source. It deletes the Keychain item first, then the registry entry. If
  the Keychain refuses the delete, nothing is removed; a rerun finishes a
  remove that stopped between the two steps.
- The setup commands (`credential source 1password`, `login`, `check`, and
  `remove`) never stop a `security` call: they wait until it exits, also
  without a terminal. A `security` call can wait on a macOS dialog, and
  stopping it while the dialog is open can leave macOS asking for the login
  Keychain in every app. A setup command that waits on a dialog no person
  sees waits until you stop it. Credential syncs and runs never show a
  dialog, and they stop a Keychain read after at most 10 seconds.
- Before each `security` call on a connection login, Runfree checks whether
  the default keychain (normally the login Keychain) is locked. The check
  reads the keychain status with `SecKeychainGetStatus` through
  `/usr/bin/osascript` and never shows a dialog. When the Keychain is
  locked, Runfree does not start `security`: a read fails as a locked
  Keychain, and `credential source login` and `credential source remove`
  refuse and change nothing. The fix is to unlock the Mac's login Keychain
  (log in to the Mac). When the check cannot tell, Runfree runs `security`.
  A `security` call on a locked Keychain can show an unlock dialog while the
  screen is unlocked, and stopping that call can leave macOS asking for the
  Keychain password again and again. For a sync or a run read, the check
  prevents that, except when the Keychain locks between the check and the
  read or the check cannot tell.
- A missing Keychain item or a revoked token is a definitive failure, so the
  proxy drops the value. A locked Keychain or a Keychain that does not answer
  is a short failure, so the proxy keeps the last good value.

A connection source is not a value. Bind an `op://` reference, or a `jwt` or
`google-service-account` source, and name the connection with `--via`:

```bash
runfree credential set-source github --from-1password op://Automation/github/token --via automation --replace-source
runfree credential set-source appstore --from-source appstore-jwt --via automation --replace-source
```

A `--via` on a `jwt` or `google-service-account` binding reads that source's
1Password key through the connection, so the key must be in a vault the
connection can read. The binding saves the connection's name, and a
`credential source login` rotation does not change the binding. A
`--from-1password` reference is read once through the connection before the
binding is saved. `--via` is refused before any read or write when:

- the source is `--from-env` or `--from-stdin`, or no source is given;
- the `--from-source` source is a command source, or is itself a connection;
- the named connection does not exist or is not a `1password` connection
  source.

### Credential policy and destinations

Allow the destination host explicitly, then configure where the proxy may inject the credential. The persisted policy retains the `tokens` field name for compatibility.

```bash
runfree credential add github --host api.github.com --from-source github-cli
runfree credential link github --host raw.githubusercontent.com
runfree credential unlink github --host raw.githubusercontent.com
runfree credential set-source github --from-env GITHUB_TOKEN
runfree credential set-source github --from-1password op://vault/item/token
runfree credential clear-source github
runfree credential remove github
runfree credential defaults --cache-for 8h
runfree credential status
runfree credential status --show-refs
runfree credential sync
runfree credential sync --watch
```

Useful options:

| Option | Applies to | Use |
| --- | --- | --- |
| `--header <name>` | `credential add`, `credential link`, `credential unlink` | Header to inject. Default is usually `Authorization`. |
| `--scheme bearer|raw` | `credential add`, `credential link` | Prefix with `Bearer ` or inject raw value. `--scheme basic` is refused before any policy write: the `basic` scheme needs a username and is available only through [service definitions](#user-defined-services). |
| `--path-prefix /path/` | credential destination | Inject only for matching request paths. |
| `--refresh-every 15m` | `credential set-source`, `credential add` | Re-resolve source on an interval. |
| `--cache-for 8h` | `credential set-source`, `credential add`, `credential defaults` | How long a value read from 1Password is used before the next read. See [1Password cache time](#1password-cache-time). |
| `--from-env`, `--from-1password`, `--from-source`, `--from-stdin` | credential source binding | Choose one credential source. |
| `--show-refs` | `credential status`, `credential source show` | Also print each `op://` reference. Without it, a 1Password binding or key prints only `1password`. Control characters in a reference print as `?`. |
| `--via <connection>` | `credential add`, `credential set-source` | Read the `--from-1password` reference, or the `--from-source` signing key, through a [1Password connection source](#1password-connection-sources). |

`credential status` prints a `last sync:` line for each credential:

| Line | Meaning |
| --- | --- |
| `ok (...) at <time>` | The last read succeeded and the proxy got the value. |
| `failed (...) at <time>` | The last read failed. |
| `stale (<reason>) — proxy holds the value resolved at <time>` | A short source failure. The proxy keeps the last good value and reads again at the next launch or when the refresh interval falls due. Inside a 1Password cache time, the line gives the time it ends instead. |
| `stale (refresh refused: <cause>) — last value resolved at <time>; the proxy may no longer hold it` | A refresh was due, but the host refused to write to the proxy, for example because the running runtime cannot be checked. Run the command that `<cause>` names, or `runfree up`. |
| `never` | No sync has run. |

For a `jwt` or `google-service-account` source, `held value: expired at
<time>` follows when the last signed value is past its TTL.
`credential sync --watch` logs a refusal once when its reason changes and once
when it clears, not on every retry. The watcher that a session starts also
logs one line when it starts and one when it stops, with the reason it
stopped. Apart from those two lines, it logs only problems.

The watcher that an interactive session starts reads 1Password through the
desktop app in the session's terminal. 1Password ties an app approval to the
terminal, so these reads use the approval you gave at launch. 1Password asks
again only after its own limits: 10 minutes without a read, or 12 hours. The
watcher starts every other source without the terminal, so no source can
prompt in the agent's screen.

The CLI selects a destination by host and header only. When a credential
already has a destination on that host and header with a different scope
(path prefix or protocol), `credential add` and `credential link` refuse
rather than report it unchanged. `credential unlink` refuses when more than
one destination of the credential matches. Each refusal names the matching
destinations and writes no policy. To change one of several destinations,
edit `.runfree/network-policy.json`, then approve it with `runfree policy approve --project`.

Credential commands never widen network policy. Use `service enable` or `mcp enable` when you want a reviewed composite workflow that manages hosts and credentials together.

#### 1Password cache time

A value read from 1Password is not read again until its cache time ends, so
1Password does not ask again at each launch or refresh. The default is 24
hours.

```bash
runfree credential defaults
runfree credential defaults --cache-for 8h
runfree credential set-source github --from-1password op://vault/item/token --cache-for 1h --replace-source
runfree credential sync
```

- `credential defaults` prints the default for every project on this host.
  With `--cache-for`, it saves a new one in
  `~/.config/runfree/credential-defaults.json`.
  An invalid file refuses every launch and credential sync, and a sync then
  also removes the values the proxy holds, as with an invalid source config.
  Save the default again to repair it, then run `runfree credential sync`.
- `--cache-for` on `credential add` or `credential set-source` sets the time
  for one credential and wins over the default. It is refused for a source
  that it cannot affect: environment variables, commands, and `jwt` sources.
- The value is a duration of at most `30d`. `0` turns the cache off: a launch
  then reads a value older than 15 minutes, and the session's watcher reads
  every value once when it starts.
- After you change an item in 1Password, run `runfree credential sync`. It
  reads every source at once, whatever the cache time.
- When the cache time ends, the next launch reads the value again, and so does
  a running session. A `--refresh-every` shorter than the cache time has no
  effect before that; a longer one delays the session's read.
- If a session's read through the 1Password app fails, for example because
  nobody answers the prompt, the session does not ask again each minute. The
  proxy keeps the old value for up to 24 more hours. The session then asks
  once more, and removes the value if that read fails too. After that, only a
  new launch or `runfree credential sync` asks. Each open session asks for
  itself. Reads through a `--via` connection never prompt, so they are retried
  each minute.
- The cache needs a running proxy that still holds the value. `runfree up`, a
  cold start, and a replaced proxy read 1Password again.
- For a `google-service-account` source, the time limits how long a running
  watcher keeps the signing key. A new session reads the key once.
- `credential status` prints the time and where it comes from, for example
  `1Password cache: 1d (built-in default)`.

## Services

Services are complete pinned desired-policy entries for package ecosystems and
providers. An entry records its definition digest, revision, selection, and
resolved hosts/request/token/OAuth semantics in `.runfree/network-policy.json`;
network authority is not stored in `runfree.json`. Built-in agent launches
review their required credentialless operational service before starting:
`agent-claude`, `agent-codex`, and `agent-antigravity` cover native
login/model traffic; `agent-pi` covers read-only model-catalog access. These are separate from credential-bearing
API-key services. Pi model-provider access remains explicit. Non-interactive
launches refuse a missing operational service and name the
`runfree service enable <id>` command to run first.

```bash
runfree service list
runfree service list --all
runfree service enable node
runfree service enable node --local
runfree service enable python
runfree service enable github --from-source github-cli
runfree service enable openai --from-env OPENAI_API_KEY
runfree service enable apple-ads --from-source apple-ads-jwt --param client-id=SEARCHADS.<uuid>
runfree service explain agent-codex
runfree service explain agent-claude
runfree service explain agent-pi
runfree service explain agent-antigravity
runfree service disable github
runfree service explain github
runfree service diff
runfree service diff --apply
```

`service list` prints the enabled services with their layer, recorded revision,
and host count. `service list --all` also prints every curated and
user-defined service that is not enabled, with an `ORIGIN` and `STATE` column.

`service explain <id>` prints a service's hosts, credential destinations,
OAuth seeds, declared parameters, and notes, whether or not it is enabled.
The notes hold the service's own setup steps and provider-specific rules,
such as which username a git credential uses or which requests are reads.
For an enabled service it also prints the layer, the approved revision, the
skipped hosts, and whether each parameter is set. `--json` prints the
definition and the approved entry as JSON.

Important enable options:

| Option | Use |
| --- | --- |
| `--from-env`, `--from-1password`, `--from-1password-item`, `--from-source`, `--from-stdin` | Bind a credential-bearing service to a host-owned source. |
| `--via <connection>` | Read the `--from-1password` reference, every `--from-1password-item` field, or the `--from-source` signing key through a [1Password connection source](#1password-connection-sources). Each binding the enable writes saves the connection. |
| `--param <key>=<value>` | Supply a declared non-secret service parameter (an OAuth client id, an account or team id); repeatable. `service explain <id>` lists a service's parameters. When the flag is absent, the host env var named by the parameter is used, then the value recorded by an earlier enable, then a prompt on a TTY; a `--from-1password-item` enable reads the item field of the same name. A missing or malformed parameter refuses the enable before anything is written. |
| `--replace-source` | Replace an existing source binding. |
| `--skip-broad` | Enable without broad multi-tenant hosts. |
| `--skip-host <host>` | Skip one service host; repeat as needed. A host that receives the service's credential, or that is its OAuth resource host or token endpoint, cannot be skipped. |
| `--read-only` | Stamp read-only/write-deny posture for service hosts. |
| `--allow-write` | Let writes to service hosts proceed without approval. |
| `--local` | Write the checkout-local desired layer instead of the project layer. |
| `--no-reload` | Leave effective controls unchanged after the desired mutation. |

### OAuth services

Some curated services reach an API through an OAuth token exchange. The
agent runs the exchange itself, but every secret in it stays in the proxy:

- The service declares OAuth seeds: a refresh token, a client secret, or
  both. Each seed is a host-owned credential source like any other, and the
  agent env var named for it holds a `runfree_oauth_*` handle, not the value.
  A non-secret value such as the client id is a declared parameter.
- `--from-1password-item op://<vault>/<item>` binds every seed from one
  1Password item. Each seed, the service's static credential, and each
  parameter is read from the item field named after its agent env var, and
  every field is read once before anything is written. A service with one
  seed and no static credential also takes `--from-source`, `--from-env`, or
  `--from-1password` for that seed.
- The token endpoint host gets a request rule that allows only `POST` on the
  endpoint path. The agent sends its token request there with handles in
  place of the seeds; the proxy replaces each handle with the real value and
  replaces the access token in the answer with a new handle. An answer that
  carries any other secret, such as a new refresh token, is refused.
- A `Bearer runfree_oauth_…` handle sent to the service's resource host is
  replaced with the real access token. A handle from another project, for
  another resource, or past its expiry is refused before any connection.

For example, `google-ads` has a refresh-token and a client-secret seed, a
static developer token, and a client-id parameter:

```bash
runfree service explain google-ads
runfree service enable google-ads --from-1password-item op://<vault>/<item>
```

User-defined services cannot declare OAuth seeds.

### Service revisions

An enabled entry keeps the revision it was enabled with. A newer Runfree
release does not upgrade it and does not warn. `runfree service diff` prints
`<id> (<layer>): revision <old> -> <new>` with the resolved semantics before
and after, and `runfree service diff --apply` writes the new entries.

`--apply` keeps each entry's recorded selection: skipped hosts, write mode,
and the request rule settings made with `host rules`. Re-running
`runfree service enable <id>` also writes the current revision. It keeps the
`host rules` settings, but it builds the rest of the entry only from that
run's flags, so an earlier `--skip-broad`, `--skip-host`, `--read-only`, or
`--allow-write` is lost unless you repeat it. `service configure` keeps the
whole selection.

A saved `host rules` setting must still fit the entry. `service diff --apply`
refuses before it writes if the new revision no longer allows a host that has
a setting, or if a setting is broader than the new revision's methods or path
prefixes for that host, or if it sets `--deny-git-push` on a host where the
new revision has no git handling. A `service enable` that newly skips such a
host is refused the same way. Each refusal names
`runfree host rules <host> --clear --service <id>`, plus `--local` for a
checkout-local service. Without `--apply`, `service diff` lists every one of
these as a `refuses:` line.

`service enable` and `service diff --apply` also check for a direct rule on
one of the service's hosts. A direct rule equal to the service's rule moves to
the service, with a notice, only when it holds no permission field (no
methods, path prefixes, write action, or git push deny); `service disable`
then removes it. Any other direct rule stays and replaces the service's rule,
with a warning that names `runfree host rules <host> --clear`. A direct rule
that restricts the host therefore stays after `service disable`.

A new revision can need a higher desired policy version; `--apply` writes
the version the content needs (see [Network Policy](#network-policy)).

### User-defined services

User-defined service ids use the `user-*` namespace and are not curated by Runfree.

```bash
runfree service custom add user-internal-api --from-file ./internal-api.runfree-service.json
runfree service custom add user-internal-api --from-file ./internal-api.runfree-service.json --replace --yes
runfree service configure user-internal-api
runfree service enable user-internal-api --from-source internal-token
runfree service custom remove user-internal-api
```

A strict JSON user-service definition contains `schemaVersion`, `id`, `label`, `revision`, `hosts`, `explanations`, optional `detect`, optional `credential`, optional `parameters` (declared non-secret inputs: `key`, `envVar`, `description`, optional `pattern` and `example`; supplied with `--param` and projected into the agent env), and optional `neverAutoSuggest`.

The optional `credential` object has `tokenDescription`, `agentEnv` (the
placeholder env names), and `credentials`, a non-empty list of destinations.
Each destination has these fields:

| Field | Required | Rule |
| --- | --- | --- |
| `host` | yes | Exact normalized hostname; one of the service's hosts. |
| `header` | yes | Header the proxy injects. |
| `scheme` | yes | `bearer` (`Bearer <token>`), `raw` (the token as is), or `basic` (`Basic base64(<username>:<token>)`). |
| `username` | with `basic` only | Required with `basic` and refused with any other scheme. 1 to 64 printable ASCII characters, with no space, control character, or `:`. It is policy data, not a secret. |
| `pathPrefix` | no | Inject only on matching request paths. |
| `protocol` | no | `git-http`: inject only on the git smart-HTTP requests (ref discovery, fetch, push) listed in [Git over HTTPS and SSH remotes](#git-over-https-and-ssh-remotes). `git-lfs`: inject only on the Git LFS batch and lock requests listed there. With a `pathPrefix` too, the request must match both. |

On one host and header, at most one destination may have each `protocol`, and
no two destinations may have the same `protocol` and `pathPrefix`. A
definition that breaks a rule is refused before anything is written. These
fields raise the desired policy version (see [Network Policy](#network-policy)).
How the proxy chooses among a host's destinations,
and the Git LFS read rule a `git-lfs` destination turns on, are in
[security-rules.md](security-rules.md#git-over-https) (`GIT-5`, `GIT-9`,
`GIT-10`).

These fields give a git credential to a host with no curated service, such as
GitHub Enterprise Server or self-hosted GitLab. A user-defined service cannot
declare git handling, so there every fetch and LFS batch is a write that waits
under `ask` (see [Residual Risks](security.md#residual-risks)).

### Git over HTTPS and SSH remotes

With a service that has git credential destinations enabled at its current
revision and a token bound, `git clone`, `fetch`, `pull`, and `push` over
HTTPS work in the sandbox. The curated `github` and `gitlab` services have
them, and a [user-defined service](#user-defined-services) can declare them
for another host. Git sends no credential of its own; the proxy adds the token
as HTTP Basic auth with the username the service declares. The token never
enters the container. `runfree service explain <id>` lists a service's git
destinations and provider rules.

The proxy attaches it only to these requests, where `…` is at least one
repository path segment:

| Request | Method | Path ends with | `protocol` |
| --- | --- | --- | --- |
| Ref discovery | `GET` | `/info/refs`, with exactly one `service=git-upload-pack` or `service=git-receive-pack` query parameter | `git-http` |
| Fetch | `POST` | `/git-upload-pack` | `git-http` |
| Push | `POST` | `/git-receive-pack` | `git-http` |
| Git LFS batch | `POST` | `/info/lfs/objects/batch` | `git-lfs` |
| Git LFS locks | `GET`, `POST` | `/info/lfs/locks` (`GET` or `POST`), `/info/lfs/locks/verify`, `/info/lfs/locks/<id>/unlock` (`POST`) | `git-lfs` |

Git LFS is mediated only on a host where the service has a `git-lfs`
destination. On a git host without one, LFS requests get no credential, every
LFS batch request is a write, and a private LFS fetch fails (see
[GIT-6](security-rules.md#git-over-https)).

Any other path, or an ambiguous spelling of one of these, gets no credential.
A fetch is a read. A push is a git push write: under the default `ask` posture
it waits for `runfree approve`, and once approved it goes out with your token.
On a curated service's git host where LFS is mediated, a Git LFS download
batch is a read and an upload is a write. To refuse pushes outright:

```bash
runfree host rules github.com --deny-git-push
```

#### SSH remotes

The sandbox's global Git config, `/home/agent/.gitconfig`, is written by the
host and mounted read-only. It rewrites exactly these remote prefixes to
HTTPS:

| Remote prefix | Rewritten to |
| --- | --- |
| `git@github.com:` | `https://github.com/` |
| `ssh://git@github.com/` | `https://github.com/` |
| `ssh://git@github.com:22/` | `https://github.com/` |
| `ssh://git@ssh.github.com:443/` | `https://github.com/` |
| `git@gitlab.com:` | `https://gitlab.com/` |
| `ssh://git@gitlab.com/` | `https://gitlab.com/` |
| `ssh://git@gitlab.com:22/` | `https://gitlab.com/` |

- The rewrite is always present, whether or not the service is enabled. A
  rewritten remote on a host that is not allowed fails with the proxy's
  denial for that host. It is routing, not enforcement: undoing it gains the
  agent nothing, because SSH has no route out of the sandbox.
- Your repository's `.git/config` is not changed; it keeps the SSH URL, and
  host Git never reads the sandbox config. Inside the sandbox, `git remote -v`
  shows the HTTPS URL, and an explicit `pushurl` and submodule URLs with these
  prefixes are rewritten too.
- Git uses the longest matching `insteadOf` prefix across all config files,
  so a repository `insteadOf` overrides these only when its prefix is longer.
- Other SSH forms are not rewritten and fail, because the sandbox has no SSH
  egress: host aliases from your `~/.ssh/config` (for example
  `git@github.com-work:`), other users or ports, and other hosts such as
  GitHub Enterprise Server or self-hosted GitLab. Use an HTTPS remote for
  those.

Git failures and their remedies are in
[troubleshooting.md](troubleshooting.md#git-over-https-fails).

## Approve-On-Write

Write-class requests can be held for a host-side decision.

```bash
runfree approvals
runfree approvals --watch
runfree approvals --clear-deny
runfree approve <id>
runfree approve <id> --deny
runfree approve <id> --scope session
runfree approve <id> --scope session --ttl 15m
```

The default approval scope is the single request. Wider scopes are explicit.

Wider scopes are session-specific. A `session` scope grants matching writes to
the requesting session until that session ends; revoking the session's
authority drops the grant. Adding `--ttl` bounds the session grant to the
requested duration, clamped to eight hours. `runfree status` lists live grants
of both signs, with remaining time for time-bounded ones.

`runfree approve <id> --scope deny-session` ("stop asking") denies matching
writes for that session. Session teardown revokes it. A policy edit does not
undo it.

## MCP

Runfree imports supported Claude and Codex MCP config into sanitized per-agent runtime config.

```bash
runfree mcp list
runfree mcp list --json
runfree mcp configure
runfree mcp configure --agent claude
runfree mcp configure --agent claude --agent codex
runfree mcp explain claude my-server
runfree mcp explain claude my-server --source project --json
runfree mcp enable claude my-server
runfree mcp enable claude my-server --no-discover --oauth-host auth.example.com
runfree mcp enable claude my-server --from-source op-token
runfree mcp auth claude my-server
runfree mcp rules claude my-server
runfree mcp rules claude my-server --tool create_issue --write ask
runfree mcp revoke claude my-server
runfree mcp revoke claude my-server --source user
```

Agent IDs are `claude` (Claude Code) and `codex` (Codex CLI). MCP actions keep the
agent as the first positional argument. The optional `configure --agent <id>`
filter is repeatable; omit it to include both agents.

Project `.mcp.json` and `.codex/config.toml` entries are imported only after approval. Static headers require a host-owned credential source.

A server name must be one that the agent's own `mcp add` accepts: letters,
numbers, `-`, and `_` for Claude, plus `:`, `@`, `/`, and `.` for Codex. It
must be at most 128 characters and must not be `__proto__`. `runfree mcp list`
shows a server with any other name as `unsupported`, and the server is skipped
with a warning. Names that differ only by case, or that map to the same
Runfree ID, are skipped together. If one of them is a user or local server,
that server stays and only the project entries are skipped (`conflict`).

Local STDIO servers run inside the agent container, never on the host. A
command that is a host path is skipped with a warning. The Codex Desktop
built-ins `node_repl` and `computer-use` are skipped silently: `runfree mcp
list` shows them as `skipped`, and `--verbose` prints one line for each. See
[Codex Desktop built-ins](architecture.md#codex-desktop-built-ins).

Loopback HTTP MCP servers, such as a dev server's
`{"type": "http", "url": "http://127.0.0.1:8089/mcp"}`, import without
credentials. Use `127.0.0.1`, not `localhost`: forms such as `127.1`
normalize to it, and `localhost`, `[::1]`, other `127.x` addresses, a URL with
userinfo, a fragment, or `$`, port 0, and a port Runfree reserves are refused.
A loopback entry keeps only `type` and `url` for Claude, and `url`, `enabled`,
`required`, `enabled_tools`, `disabled_tools`, `startup_timeout_sec`, and
`tool_timeout_sec` for Codex; a listed Codex key of the wrong type is refused.
Inside the session the URL
reaches only a process in the session, unless a host service holds the port.
To reach a dev server on the host, approve the port separately:

```bash
runfree host-service add astro --port 8089
```

`runfree mcp enable` and `runfree mcp explain` show the reach as
`host-service`, `container-local`, or `unknown` with a reason, and a launch
warns when no host service backs the port. For a loopback entry, `mcp enable`
makes no discovery call and refuses `--oauth-host`, and `runfree mcp auth`
refuses it. A loopback entry cannot carry
headers, helpers, or OAuth settings, and its tool calls do not pass the proxy,
so write approval and `runfree mcp rules` do not apply. Plain HTTP to any other
host is refused. An HTTPS server URL, OAuth metadata URL, or OAuth token
endpoint must name a hostname, not an IP address, and an OAuth metadata URL or
token endpoint must itself use `https:`.
`runfree mcp list` shows a refused entry as `unsupported`, target `excluded`.

To log in to an OAuth server, run `runfree mcp auth <agent> <server>`:

```text
$ runfree mcp auth codex my-server
Sign in to my-server at auth.example.com:

https://auth.example.com/authorize?...

Waiting for sign-in... (Ctrl-C to cancel)
Login finished. codex sessions you start now can use my-server.
```

The command starts a short session that runs only the agent's own login, and
prints the sign-in URL on one line. Open it in a browser on the same computer.
Runfree does not open it, and it does not check that the site belongs to the
server: read the site name before you sign in. The command ends when the login
ends, after 10 minutes, or on Ctrl-C. Its exit code is 0 only if the agent's
login reported success. Writes that need approval are refused in this session.

OAuth login also works in any session. When an approved MCP server can use OAuth,
each `runfree claude`, `codex`, `pi`, or `shell` session gets its own loopback
callback port. In Claude, type `/mcp` and select the server; in Codex or a
shell, run `codex mcp login <server>`. Then open the URL the client prints.
In the Codex UI, `/mcp login <server>` also works; if it fails, see
[A Codex MCP login says `Address in use`](troubleshooting.md#a-codex-mcp-login-says-address-in-use).
Two sessions can log in at the same time. A provider that accepts only one
pre-registered callback port works only while its session holds the project's
first port. Each session tries up to 32 callback ports; when all are taken,
the launch fails with a retry instruction.

### Enable an MCP server in one step

`runfree mcp enable <agent> <server>` shows one review and asks once. The
review lists every change:

- the project approval (project entries);
- the credential source (static-header entries; `--from-env`,
  `--from-1password`, `--from-source`, or `--from-stdin`);
- the MCP endpoint host;
- each OAuth host, with where it came from: `discovered` (and the metadata
  that named it) or `--oauth-host`;
- for each recorded token endpoint, the line `other apps that log in at
  <url> will stop working in the sandbox`: the proxy mediates every login at
  that exact URL for this server.

After you accept, Runfree saves the changes and applies them to a running
proxy. For OAuth servers it then prints the login command
(`runfree mcp auth`). Pass `--login` to run that login at once; it needs a
terminal.

To find the OAuth hosts, Runfree reads the server's OAuth metadata from the
host with plain HTTPS GETs that carry no credentials, and asks first
before it contacts a host a project file names. Login and refresh at the
recorded endpoints skip write approval, at most 30 a minute per server; a host
set to `deny` stays denied. The rules are in [security-rules.md](security-rules.md#mcp).

| Option | Meaning |
| --- | --- |
| `--source user\|local\|project` | Choose the entry when more than one matches. User and local entries need no approval; `enable` records only their OAuth hosts. |
| `--oauth-host <host>` | Also allow this exact host for the server (repeatable). It is allowed as given, like `runfree host add`, and it must pass the [host rule](#oauth-hosts-on-another-host). The proxy mediates a token or registration endpoint there that the server's OAuth metadata names. While only MCP records allow the host, the proxy refuses any other OAuth token or registration request to it, and any request with a body it cannot check (see below). |
| `--no-discover` | Make no network call. Use only `--oauth-host` hosts. |
| `--login` | Run the OAuth login (`runfree mcp auth`) after enabling. It needs a terminal. Without it, `enable` prints the login command. |
| `--from-env`, `--from-1password`, `--from-source`, `--from-stdin` | Bind a project entry's static header to a host-owned credential source. Choose one. |
| `--via <connection>` | Read the `--from-1password` reference, or the `--from-source` signing key, through a [1Password connection source](#1password-connection-sources). |
| `--replace-source` | Replace an existing credential source for this server. |

Discovery needs a terminal. Without one, `mcp enable` refuses before any DNS
lookup unless you pass `--no-discover`; then the command line names every
change and is itself the approval.

#### OAuth hosts on another host

A server's OAuth metadata may put its token endpoint on another host than the
MCP endpoint: for example, the server at `api.example.com` and the token
endpoint at `example.com`. `mcp enable` accepts such an endpoint only when the
metadata came from an authorization server that the server's
protected-resource metadata named, or from a declared `authServerMetadataUrl`.
A registration endpoint on another host is accepted only on the host of that
token endpoint, and the proxy matches it by exact path. The review labels the
host:

```text
  allow host example.com  [OAuth, token endpoint on another host]
      token_endpoint https://example.com/oauth/token
      named by authorization server https://api.example.com/ (its metadata issuer matches)
      which https://api.example.com/.well-known/oauth-protected-resource/mcp named
      this server's OAuth tokens and refresh tokens will be sent to this host
      other apps that log in at https://example.com/oauth/token will stop working in the sandbox
      limited to GET, HEAD, OPTIONS, and POST on paths starting with /.well-known, /oauth/token
```

If the current policy already allows the host (desired policy or `host add`),
its rules stay, and the proxy mediates only the exact endpoint. The label
then says so:

```text
  allow host example.com  [OAuth, token endpoint on another host]
      token_endpoint https://example.com/oauth/token
      named by authorization server https://api.example.com/ (its metadata issuer matches)
      which https://api.example.com/.well-known/oauth-protected-resource/mcp named
      example.com is ALREADY ALLOWED for all paths (current policy); its rules stay
      token replies from https://example.com/oauth/token will be held by the proxy for MCP server claude my-server
      approve only if this address belongs to the same service
      other apps that log in at https://example.com/oauth/token will stop working in the sandbox
```

`for all paths` is left out when the host has request rules. A host with both
endpoints is labeled `[OAuth, token and registration endpoints on another
host]`. `runfree mcp explain` shows the host as `discovered, token endpoint on
another host`, and an exact-path registration endpoint with `(exact path)`.

**Host rule.** An MCP server cannot use an OAuth host or endpoint where
another login's tokens pass. This applies to discovered hosts and endpoints,
`--oauth-host` hosts, and the server's declared token endpoint and
`authServerMetadataUrl`. Runfree refuses the host or endpoint when:

- the proxy injects a credential on the host;
- the host belongs to a curated service, enabled or not (for example
  `github.com` or `oauth2.googleapis.com`; `runfree service list --all` lists
  the services and `runfree service explain <id>` their hosts);
- another MCP server in the project uses the host as its endpoint host, a
  declared OAuth host, or a recorded OAuth host. The same server enabled for
  both agents counts as one server, so two servers cannot share an OAuth host;
- the endpoint is another OAuth provider's token or registration endpoint, or
  overlaps one.

The server's own MCP endpoint host is never refused for itself. At `mcp
enable`:

- A refused `--oauth-host` host or declared endpoint stops the command before
  any discovery call. Nothing is saved.
- A refused endpoint in discovered metadata drops that whole metadata
  document. The review lists it under `not added`.
- When a well-known host is refused and no token endpoint is left, the command
  stops and names a static token instead:

```text
cannot use https://github.com/login/oauth/access_token as a token endpoint for claude gh:
  github.com is a well-known host; other logins there would be captured.
  use a token instead: add "headers": {"Authorization": "Bearer ${GH_MCP_TOKEN}"} to the server entry, remove its OAuth settings, and run
    runfree mcp enable claude gh --source project --from-env GH_MCP_TOKEN
nothing was saved
```

For Codex the header step is `set bearer_token_env_var = "GH_MCP_TOKEN" in
the server entry`. For a user or local entry the command is `runfree
credential set-source <token-name> --from-env <ENV>`, with the token name
Runfree prints. The proxy keeps the token and injects it; the agent sees a
placeholder.

Each launch checks the same rules again. If a later change makes one apply (a
new credential, a service, or another server on the host), Runfree drops the
claim with a warning, and the proxy refuses token requests at its endpoints.
To restore it, remove the conflicting use and run `runfree mcp enable` again,
or remove the server with `runfree mcp revoke`. A later `runfree host add` for
the host does not drop the claim: the host gets its new rules, and the exact
endpoint stays mediated.

**Hosts only MCP allows.** A host that only `mcp enable` records allow, and
not desired policy, `host add`, a service, or an MCP endpoint, is a
record-only host. On a record-only host the proxy refuses a request that no
server mediates, with any method, before any upstream connection and before
any approval prompt, when:

- its query or body carries `grant_type`, `refresh_token`, `redirect_uris`,
  or `code` together with `code_verifier`;
- it is `multipart/form-data`, its body has no `Content-Length` or is larger
  than 16 KiB, its body or content encoding cannot be decoded, it declares a
  charset other than UTF-8 or US-ASCII, or its body contains a NUL byte;
- it is a WebSocket upgrade. The proxy cannot read an upgrade's reply, so it
  also refuses upgrades to any endpoint URL a server claims; send those
  requests over HTTPS.

The denial reason is `oauth-endpoint-not-mediated`. An `--oauth-host` host is
record-only too, so the second and third rules can refuse a large upload or a
WebSocket there. `runfree host add <host>` allows the host outside MCP and
ends these rules, and with them the grant refusal: a token request there that
the proxy does not mediate then returns real tokens to the agent. On a host
where a dropped or disputed claim left a blocked endpoint, the proxy refuses
grant-shaped requests on every path, so variants such as `/oauth/token/` are
caught too. See
[An OAuth request was refused as not mediated](troubleshooting.md#an-oauth-request-was-refused-as-not-mediated).

**One server for both agents.** When the same server (name, source,
endpoint, and OAuth settings) is enabled for Claude and for Codex, both agents
share one OAuth login. The proxy files its tokens under one owner agent: the
one enabled first. When the shared group first forms, and once after an
upgrade, Runfree clears the server's proxy OAuth state and warns that each
agent needs a new login. If Runfree cannot store the owner in its state
directory, it warns, and the proxy refuses the server's logins until a later
launch can write the file.

OAuth hosts are not written to `.runfree/network-policy.json`. They are
host-owned records bound to the reviewed server config: if a project entry
changes, or a user entry is deleted, its hosts stop applying. `runfree mcp
revoke <agent> <server>` removes exactly the hosts that `enable` added. A host
that desired policy or a service also names stays allowed. `runfree mcp
explain` lists the recorded hosts and endpoints.

`runfree mcp revoke` also clears the proxy's OAuth state for the server: its
tokens, its `runfree_oauth_*` handles, and the issuers and endpoints the proxy
found at run time. It does this for every source of that agent and server
name. It also clears the other agent's state when that agent has an entry with
the same server name and source, because such a server shares its login, and
prints `claude and codex share one OAuth login for <server> ...`. The login
stays with its owner while the owner's entry is configured; when the owner's
entry is gone, the next launch moves the login to the other agent and clears
the state again. Revoking only the agent that does not own
the login does not stop that agent from logging in through the owner's
endpoint while the owner stays enabled; revoke both to end it. A later `mcp enable` needs a new login.
Revoke prints one of these lines:

| Line | Meaning |
| --- | --- |
| `proxy OAuth state for <agent> <server>: cleared (...)` | The running proxy confirmed that it applied the policy that clears the state. |
| `...: not cleared yet; the proxy clears it when it next starts ...` | No proxy runs now. The clear is saved and happens at the next start. |
| `...: not proven cleared; ...` | A proxy runs, but it did not confirm the clear (for example, it is from an older Runfree version). It happens when the proxy next starts on this version. |

If Runfree finds its record of cleared servers damaged or missing, it clears
the OAuth state of every MCP server, and each server needs a new login. A
damaged record also prints a warning; a missing one (the first start after
upgrading from a release without it) does not.

## Dependency Overlays

```bash
runfree deps plan
runfree deps install
runfree deps doctor
runfree deps reset --force
```

Dependency overlays install common dependency artifacts inside Runfree-owned Docker volumes instead of host artifact directories.

## Project Agent Image

```bash
runfree image init
$EDITOR .runfree/image/Dockerfile
runfree image approve-context
runfree rebuild
```

Project Dockerfiles extend `RUNFREE_BASE_IMAGE`. Full image overrides are not supported. Wide build contexts require explicit host-state approval.

Name the agent user `agent` in the Dockerfile (`USER agent`, `COPY --chown=agent:agent`), never the number 1000. On Linux the agent has your uid and primary gid, so the number differs between users.

The image is rebuilt when its inputs change. For a narrow build context (the `.runfree/image/` directory) every file in the context counts as an input. For a wide build context (the project root) only the Dockerfile counts: the project tree is too large to fingerprint on every launch, so a change to a file the Dockerfile copies in does not trigger a rebuild on its own. Run `runfree rebuild` after changing such a file.

## Optional Runtime Helpers

### VNC

```bash
runfree vnc
runfree vnc --host-port 5902
runfree vnc --clipboard
runfree vnc status
runfree vnc stop
runfree vnc restart --host-port 5902
```

VNC forwards an agent display to host loopback through a sidecar. The agent image must provide `x11vnc` and an X display. The VNC stream is untrusted input to your viewer.

### Port forwarding

```bash
runfree forward 3000
runfree forward 8080 --agent-port 3000
runfree forward 3000 stop
runfree forward stop
runfree forward status
```

`runfree forward` publishes `127.0.0.1:<port>` on the host to the agent's port
through a labeled ingress forwarder, for previewing a dev server the agent runs
(a web app, a docs site, an API under test). The positional port sets both
sides; `--host-port` and `--agent-port` override each side and are valid only
with `start`. A bare `stop` closes all of this project's port forwards; `stop`
with a port closes that one. The host-facing network is derived from the project
id, so a forward cannot be pointed at a shared bridge.

The forward is host→agent only and never carries egress. It reaches the
agent's network interface, not its loopback, so a service bound only to
`127.0.0.1` inside the session is unreachable while the forward still reports
success. Treat what it serves as untrusted agent output in your unsandboxed
browser (see [Trust Boundary](security.md#trust-boundary)).

### Runfree inbox

```bash
runfree inbox paste
runfree inbox paste --copy
runfree inbox clean
runfree inbox clean --all
```

On macOS, `inbox paste` imports a clipboard image into Runfree state and prints its read-only `/runfree/inbox/...` container path.

### Git worktrees

```bash
runfree git repair-worktree-links
```

Repairs host Git metadata to use relative worktree links.

Create worktrees inside the mounted project, for example `.worktrees/feature`,
so the host and the sandbox can both reach them. Sandbox Git uses relative
worktree links by default. On the host, use `git worktree add --relative-paths`,
or set `git config --local worktree.useRelativePaths true` once for the
repository. Both need host Git 2.48 or newer.

With older host Git, or none, Runfree still launches where it safely can:

| Host Git | What happens |
| --- | --- |
| Older than 2.48 | Launch continues with one warning: a worktree created inside the sandbox would make the repository unreadable to host Git. |
| Older than 2.48, with a nested worktree or launched from a linked worktree | Launch refuses before writing any state, because the layout needs 2.48+. `runfree git repair-worktree-links` refuses too. |
| Not installed, non-Git project | Launch continues with a warning. |
| Not installed, Git repository | Launch refuses, because Runfree reads the repository's layout through Git. |
| 2.48+ with an unsupported layout (absolute links, such as a stale `/workspace` link) | Startup stops and names the repair command to run on the host from the main checkout. |

Upgrading host Git fixes every case. `runfree status` prints host Git's
version and worktree capability:
`host git: <version> (worktrees: enabled|disabled)`. The exact messages and
their remedies are in
[troubleshooting.md](troubleshooting.md#host-git-is-too-old-or-missing).

## Assets, Updates, And Version

```bash
runfree assets status
runfree assets clean
runfree update
runfree version
```

`runfree update` prints guidance; it does not replace the binary. A patch
release installs over the old executable in place: Homebrew and
`scripts/install.sh` both replace it, and the script refuses on a checksum
mismatch. Stop each project's runtime with `runfree stop` first.

## Uninstalling And Cleaning Up

Removing the binary removes the binary. It does not remove anything Runfree
created, and the things it created are in four separate places.

**1. The binary.**

```bash
brew uninstall runfree
# or, if installed with the script
rm ~/.local/bin/runfree
```

**2. Per-project Docker resources.** Do this *before* removing the binary, from
inside each project, because `destroy` is what knows which resources belong to
that project:

```bash
runfree resources        # what exists for this project
runfree destroy          # stop services, remove volumes, project images, orphans
runfree destroy --force  # also ends live sessions and removes unclaimed residue
```

`destroy` removes this project's dependency overlay volumes. Anything the agent
installed into them is gone with them.

**3. Project files.** `.runfree/` is yours: it is committed policy and config,
and nothing removes it for you. Delete it when you no longer want the project
sandboxed.

**4. Host state outside the repository.** XDG data and state hold materialized
runtime assets, host-owned approvals and effective controls, per-project agent
state, and proxy CA material:

```bash
runfree assets status    # where embedded runtime assets live
runfree assets clean     # remove superseded asset versions
```

Removing a project's state directory (by default
`~/.local/state/runfree/projects/<project-hash>/`) discards its approvals and its
per-project agent state. That includes **native Claude and Codex login state**:
after removing it, those agents log in again from scratch in that project.
Proxy-managed credentials are not stored there — they are resolved from your
host sources each time — so removing state does not lose a token you still hold
elsewhere.

Do not hand-delete XDG runtime materializations while a project still has
lifecycle records or pending transactions referencing them. Use
`runfree destroy` first.

## Common Workflows

### Add a private API

```bash
runfree credential source add internal-api -- op read op://dev/internal-api/token
runfree host add api.internal.example.com \
  --method GET \
  --method POST \
  --request-path-prefix /v1/
runfree credential add internal-api \
  --host api.internal.example.com \
  --from-source internal-api
```
