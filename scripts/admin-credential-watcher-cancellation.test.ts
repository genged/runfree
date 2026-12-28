import childProcess from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { afterEach, describe, expect, test, } from "vitest";

import { RUNFREE_RUNTIME_DIGEST } from "../packages/cli/src/embedded-assets.generated.ts";
import { projectHash } from "../packages/cli/src/project-identity.ts";
import {
  sourceAddCommandIntent,
  sourceAddJwtIntent,
  credentialSyncIntent,
} from "../packages/cli/src/admin/options.ts";
import {
  prepareRuntimeTokenSources,
} from "../packages/cli/src/admin/admin-core.ts";
import { CREDENTIAL_WATCH_HARNESS_ENTRY_SOURCE, credentialWatchHarnessEntryArgv } from "../tests/support/prebuilt-entry.ts";
import type { TokenResolutionReceipt } from "../packages/cli/src/token-resolution.ts";
import type { CredentialWatchHarnessConfig } from "./credential-watch.test-harness.ts";

import {
  installAdminTestFixture,
  repoRoot,
  tmpBase,
  tmp,
  home,
  fakeCommandHandlers,
  writeFixtureRepo,
  runAdmin,
  writeTokenConfig,
  readTokenStatus,
  unstampWatchLine,
  WATCH_LOG_STAMP,
  adminStateDir,
  adminProjectInfoForTokenSync,
  selectEffectiveControlsFromProjectPolicy,
  installTokenSyncDockerFake,
  proxyTokenRemovalIndexes,
  proxyTokenWriteIndexes,
  tokenReceiptsFilePath,
  tokenStatusFilePath,
  exampleTokenPolicy,
} from "./admin-token-policy.test-harness.ts";

installAdminTestFixture();

// F08: cancelling a credential watch — the session exits (its parent closes
// the lifetime pipe and signals the watcher), a Ctrl-C, a vanished parent, a
// signal — must never read as a definitive provider failure that deletes a
// valid shared credential.
//
// These are real-subprocess reproductions. The session parent is
// scripts/credential-watch.test-harness.ts, which starts and stops the watcher
// through the production `nodeRuntimeIO` (or, for the pipe-only close and
// recycled-PID cases, through the production spawn plan), under Node or Bun. The watcher installs the CLI's
// own signal handlers and runs the production `credentialSyncIntent`. The
// providers (`op`, and a `gh` command source) are real shell scripts on the
// sanitized host PATH, so the watcher's `spawnSync` sees real exits and real
// signals. Docker is the same in-process fake as the rest of this file, reached
// from the watcher through a small executable bridge on a Unix socket.
//
// `reproduction` marks a test that reproduced the defect before the fix (as
// an expected failure). Each marks the point where its effect assertion
// runs, and the last test of the block fails if a reproduction that started
// never got there, so a harness failure can never pass for evidence. The
// other tests pin behavior that must not change: genuine failures while the
// parent is alive.
describe("credential watcher cancellation (F08)", () => {
  // Measured from the cancelling event: the watcher and every provider
  // process it started are gone, and nothing it does afterwards reaches the
  // proxy. Covers a TERM grace, a KILL, and the join (design addendum).
  const CANCELLATION_BOUND_MS = 8_000;
  const harnessArgv = credentialWatchHarnessEntryArgv();
  const syncInput = { verbose: false, watch: false, quiet: false, delayFirstSync: false, cacheSourceSecrets: true } as const;

  type ProviderEvent = { kind: "start" | "end"; pid: number; ppid?: number; sub: string; item: string; status?: number };
  type Provider = { dir: string; bin: string; setMode: (sub: "read" | "document" | "command", mode: string, item?: string) => void; events: () => ProviderEvent[] };
  type WatchParent = { child: childProcess.ChildProcess; configPath: string; watcherPid: number; send: (command: string) => void };

  let bridge: net.Server | undefined;
  let releaseHeldWrites: (() => void) | undefined;
  // Reproduction name -> whether it reached its effect assertion.
  const reproductionProgress = new Map<string, boolean>();

  function reproduction(name: string, body: () => Promise<void>): void {
    test(name, async () => {
      reproductionProgress.set(expect.getState().currentTestName ?? name, false);
      await body();
    }, 60_000);
  }

  function reached(): void {
    const name = expect.getState().currentTestName;
    if (name !== undefined) reproductionProgress.set(name, true);
  }

  // Kills only processes this test can prove it owns, from a fresh listing:
  // every harness, provider and bridge process carries this test's unique
  // temporary directory in its argv, and their descendants (a provider's
  // `sleep`) are found through the parent links of that same listing. A PID
  // remembered from earlier is never signalled: it may have been reused.
  function killOwnedProcesses(): void {
    const listing = childProcess.spawnSync("ps", ["-A", "-ww", "-o", "pid=", "-o", "ppid=", "-o", "args="], { encoding: "utf8" });
    if (listing.status !== 0) return;
    const rows = listing.stdout.split("\n").flatMap((line) => {
      const match = /^\s*(\d+)\s+(\d+)\s+(.*)$/.exec(line);
      return match ? [{ pid: Number(match[1]), ppid: Number(match[2]), args: match[3] }] : [];
    }).filter((row) => row.pid !== process.pid && row.pid !== listing.pid);
    const owned = new Set(rows.filter((row) => row.args.includes(tmpBase)).map((row) => row.pid));
    for (let grew = true; grew;) {
      grew = false;
      for (const row of rows) {
        if (!owned.has(row.pid) && owned.has(row.ppid)) {
          owned.add(row.pid);
          grew = true;
        }
      }
    }
    for (const pid of owned) {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        // Exited since the listing.
      }
    }
  }

  afterEach(async () => {
    releaseHeldWrites?.();
    releaseHeldWrites = undefined;
    killOwnedProcesses();
    await new Promise<void>((resolve) => {
      if (!bridge) return resolve();
      bridge.close(() => resolve());
    });
    bridge = undefined;
  });

  function readProviderEvents(dir: string): ProviderEvent[] {
    const logPath = path.join(dir, "provider.log");
    if (!fs.existsSync(logPath)) return [];
    return fs.readFileSync(logPath, "utf8").split("\n").filter(Boolean).map((line) => {
      const [kind, pid, third, fourth, fifth] = line.split(" ");
      return kind === "start"
        ? { kind: "start", pid: Number(pid), ppid: Number(third), sub: fourth, item: fifth }
        : { kind: "end", pid: Number(pid), sub: third, item: fourth, status: Number(fifth) };
    });
  }

  // A scripted provider: `op` (read, document get) or a `gh` command source.
  // Its behavior per subcommand (and optionally per vault item) comes from a
  // mode file, so one executable serves the seed sync and the watcher. It logs
  // `start` before acting and `end` only when it ran to completion, so a
  // missing `end` proves the process was killed. It never prints a real value.
  function installScriptedProvider(name: "op" | "gh"): Provider {
    const dir = fs.mkdtempSync(path.join(tmpBase, `${name}-provider-`));
    const bin = path.join(dir, "bin");
    fs.mkdirSync(bin);
    const script = [
      "#!/bin/sh",
      `dir='${dir}'`,
      `case "${name}:$1" in`,
      "  op:read) sub=read; rest=\"${2#op://}\"; rest=\"${rest#*/}\"; item=\"${rest%%/*}\" ;;",
      "  op:document) sub=document; item=\"$3\" ;;",
      `  *) sub=command; item=${name} ;;`,
      "esac",
      "mode=ok",
      "if [ -f \"$dir/mode-$sub-$item\" ]; then read -r mode < \"$dir/mode-$sub-$item\"; elif [ -f \"$dir/mode-$sub\" ]; then read -r mode < \"$dir/mode-$sub\"; fi",
      "echo \"start $$ $PPID $sub $item\" >> \"$dir/provider.log\"",
      "status=0",
      "case \"$mode\" in",
      "  ok) echo \"dummy-$item-value\" ;;",
      // Dies with the process group's SIGTERM, or with spawnSync's timeout kill
      // (an orphaned `sleep 1` holds the output pipe for at most a second).
      "  hang) while :; do sleep 1; done ;;",
      // A provider that ignores SIGTERM (inherited by its `sleep`), then fails
      // with empty stderr: the shape the classifier calls definitive.
      // Outlives the cancellation bound by a margin.
      "  ignore-term-fail) trap '' TERM; sleep 10; status=1 ;;",
      // Not signaled (a crashed parent signals nobody): fails later.
      "  slow-fail) sleep 2; status=1 ;;",
      "  fail-empty) status=1 ;;",
      "  fail-unmatched) echo 'not a field secret reference' >&2; status=1 ;;",
      // How a revocation at the source shows: a classified definitive failure.
      "  fail-not-found) echo \"\\\"$item\\\" isn't an item in the \\\"Private\\\" vault\" >&2; status=1 ;;",
      // A private key the test wrote next to the script (a JWT source's key).
      "  pem) cat \"$dir/pem\" ;;",
      // The provider's own signal, with the parent alive.
      "  self-term) kill -TERM $$; sleep 5 ;;",
      "esac",
      "echo \"end $$ $sub $item $status\" >> \"$dir/provider.log\"",
      "exit $status",
      "",
    ].join("\n");
    fs.writeFileSync(path.join(bin, name), script, { mode: 0o755 });
    return {
      dir,
      bin,
      setMode: (sub, mode, item) => fs.writeFileSync(path.join(dir, item ? `mode-${sub}-${item}` : `mode-${sub}`), `${mode}\n`),
      events: () => readProviderEvents(dir),
    };
  }

  // The bridge client's wire format, chosen so a client needs no JSON:
  //   request:  argc NUL, each argument NUL, envc NUL, each `NAME=value` NUL,
  //             then stdin to the end of the stream (the client half-closes);
  //   response: `<status>\n<stdout byte length>\n`, stdout, then stderr.
  // Arguments and environment entries cannot hold a NUL.
  const PERL_BRIDGE_CLIENT = [
    "my $path = $ENV{FAKE_DOCKER_BRIDGE_SOCKET};",
    "my $s;",
    // Linux: the address is packed by hand, because loading the Socket module
    // costs more than the rest of the client. Elsewhere (macOS has another
    // sockaddr_un layout) the module packs it.
    "if ($^O eq 'linux') {",
    "  socket($s, 1, 1, 0) or die \"socket: $!\";",
    "  connect($s, pack('S a108', 1, $path)) or die \"connect: $!\";",
    "} else {",
    "  require Socket;",
    "  socket($s, Socket::PF_UNIX(), Socket::SOCK_STREAM(), 0) or die \"socket: $!\";",
    "  connect($s, Socket::pack_sockaddr_un($path)) or die \"connect: $!\";",
    "}",
    "binmode($_) for ($s, \\*STDIN, \\*STDOUT, \\*STDERR);",
    "my $input = do { local $/; <STDIN> };",
    "my @env = map { \"$_=$ENV{$_}\" } keys %ENV;",
    "select((select($s), $| = 1)[0]);",
    "print {$s} join(\"\\0\", scalar(@ARGV), @ARGV, scalar(@env), @env, defined $input ? $input : '');",
    "shutdown($s, 1);",
    "my $response = do { local $/; <$s> };",
    "my ($status, $length, $rest) = split(/\\n/, defined $response ? $response : '', 3);",
    "if (!defined $rest) { print STDERR \"fake docker bridge: no answer\\n\"; exit 1; }",
    "print STDOUT substr($rest, 0, $length);",
    "print STDERR substr($rest, $length);",
    "exit $status;",
  ];
  // The same exchange, for a host without a usable Perl.
  const NODE_BRIDGE_CLIENT = [
    "const net = require('node:net');",
    "const chunks = [];",
    "process.stdin.on('data', (chunk) => chunks.push(chunk));",
    "process.stdin.on('end', () => {",
    "  const socket = net.connect(process.env.FAKE_DOCKER_BRIDGE_SOCKET);",
    "  const answer = [];",
    "  socket.on('data', (chunk) => answer.push(chunk));",
    "  socket.on('end', () => {",
    "    const response = Buffer.concat(answer);",
    "    const statusEnd = response.indexOf(10);",
    "    const lengthEnd = response.indexOf(10, statusEnd + 1);",
    "    if (statusEnd < 0 || lengthEnd < 0) { process.stderr.write('fake docker bridge: no answer\\n'); process.exitCode = 1; return; }",
    "    const stdoutEnd = lengthEnd + 1 + Number(response.subarray(statusEnd + 1, lengthEnd).toString());",
    "    process.stdout.write(response.subarray(lengthEnd + 1, stdoutEnd));",
    "    process.stderr.write(response.subarray(stdoutEnd));",
    "    process.exitCode = Number(response.subarray(0, statusEnd).toString());",
    "  });",
    "  const args = process.argv.slice(2);",
    "  const env = Object.entries(process.env).map(([name, value]) => `${name}=${value}`);",
    "  socket.write([args.length, ...args, env.length, ...env, ''].join('\\0'));",
    "  socket.end(Buffer.concat(chunks));",
    "});",
  ];
  let bridgeClient: string | undefined;

  // Every `docker` call of a watcher starts this client, about ten times per
  // credential sync, so its start time is a large share of each test. Perl
  // starts in a few milliseconds, where Node takes about forty. Node remains
  // the fallback: nothing here may depend on a tool the host might not have.
  function dockerBridgeClient(): string {
    if (bridgeClient !== undefined) return bridgeClient;
    const perl = childProcess.spawnSync("/bin/sh", ["-c", "command -v perl"], { encoding: "utf8" }).stdout.trim();
    // A kernel truncates an overlong interpreter line (Linux at 127 bytes).
    const usable = path.isAbsolute(perl) && !/\s/.test(perl) && perl.length < 100
      && childProcess.spawnSync(perl, ["-e", "exit 0"]).status === 0;
    bridgeClient = usable
      ? [`#!${perl}`, ...PERL_BRIDGE_CLIENT, ""].join("\n")
      : [`#!${process.execPath}`, ...NODE_BRIDGE_CLIENT, ""].join("\n");
    return bridgeClient;
  }

  function parseBridgeRequest(raw: Buffer): { args: string[]; env: NodeJS.ProcessEnv; input: string } {
    let offset = 0;
    const field = (): string => {
      const end = raw.indexOf(0, offset);
      if (end < 0) throw new Error("fake docker bridge: truncated request");
      const value = raw.subarray(offset, end).toString("utf8");
      offset = end + 1;
      return value;
    };
    const fields = (): string[] => Array.from({ length: Number(field()) }, field);
    const args = fields();
    const env: NodeJS.ProcessEnv = {};
    for (const entry of fields()) {
      const separator = entry.indexOf("=");
      env[entry.slice(0, separator)] = entry.slice(separator + 1);
    }
    return { args, env, input: raw.subarray(offset).toString("utf8") };
  }

  // Replaces the fake docker stub with an executable that forwards argv, env
  // and stdin to this process, which answers from the same in-process handler
  // the in-process tests use (one emulated proxy token store for both). A
  // held write is applied to the store at once (the remote side completed)
  // but its answer waits until released: an in-flight `docker exec`.
  async function startDockerBridge(fakeBin: string, options: { holdTokenWrites?: boolean } = {}): Promise<{ socketPath: string; heldWrite: Promise<void> }> {
    const dockerPath = path.join(fakeBin, "docker");
    const dockerRealPath = fs.realpathSync(dockerPath);
    const handler = fakeCommandHandlers.get(dockerRealPath);
    if (!handler) throw new Error("test setup: the docker fake must be installed before its bridge");
    const socketPath = path.join(tmpBase, "docker-bridge.sock");
    fs.writeFileSync(dockerPath, dockerBridgeClient(), { mode: 0o755 });
    let markWriteHeld: () => void = () => {};
    const heldWrite = new Promise<void>((resolve) => {
      markWriteHeld = resolve;
    });
    const released = new Promise<void>((resolve) => {
      releaseHeldWrites = resolve;
    });
    bridge = net.createServer({ allowHalfOpen: true }, (socket) => {
      const chunks: Buffer[] = [];
      socket.on("error", () => {});
      socket.on("data", (chunk: Buffer) => {
        chunks.push(chunk);
      });
      socket.on("end", async () => {
        const request = parseBridgeRequest(Buffer.concat(chunks));
        const result = handler(request.args, { env: request.env, input: request.input }, dockerRealPath);
        const isTokenWrite = request.args[0] === "exec" && /mv "\$tmp" '\/run\/runfree-proxy-secrets\//.test(String(request.args.at(-1)));
        if (options.holdTokenWrites && isTokenWrite) {
          markWriteHeld();
          await released;
        }
        if (!socket.destroyed) {
          const stdout = Buffer.from(String(result.stdout ?? ""));
          socket.end(Buffer.concat([Buffer.from(`${result.status ?? 1}\n${stdout.length}\n`), stdout, Buffer.from(String(result.stderr ?? ""))]));
        }
      });
    });
    await new Promise<void>((resolve) => bridge?.listen(socketPath, resolve));
    return { socketPath, heldWrite };
  }

  function harnessEnv(fakeDocker: { dockerLog: string; fakeBin: string }, socketPath: string, providerBins: string[], extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
    return {
      ...process.env,
      HOME: home,
      XDG_CONFIG_HOME: path.join(home, ".config"),
      XDG_DATA_HOME: path.join(home, ".local/share"),
      XDG_STATE_HOME: path.join(home, ".local/state"),
      CODEX_HOME: path.join(home, ".codex"),
      RUNFREE_PACKAGE_ROOT: tmp,
      RUNFREE_RUNTIME_ROOT: path.join(repoRoot, "packages/agent-runtime"),
      RUNFREE_PROJECT_ID: projectHash(tmp),
      RUNFREE_RUNTIME_DIGEST,
      RUNFREE_TEST_FAKE_DOCKER: "1",
      FAKE_DOCKER_LOG: fakeDocker.dockerLog,
      FAKE_DOCKER_BRIDGE_SOCKET: socketPath,
      OP_SERVICE_ACCOUNT_TOKEN: "op-session",
      PATH: [fakeDocker.fakeBin, ...providerBins, process.env.PATH ?? ""].join(path.delimiter),
      // Short real sleeps (the simulated clock still advances by the full
      // interval). Not 0: a zero sleep never yields to the event loop, so the
      // watcher could never observe its pipe or run a signal handler between
      // passes, which production's 5 s ticks do. Plus a bounded watch for the
      // cases where nothing cancels it.
      RUNFREE_TEST_TOKEN_SYNC_WATCH_SLEEP_MS: "50",
      RUNFREE_TEST_TOKEN_SYNC_WATCH_ITERATIONS: "1",
      ...extra,
    };
  }

  function writeHarnessConfig(config: Omit<CredentialWatchHarnessConfig, "projectRoot" | "stateDir" | "runtimeRoot" | "project">): string {
    const configPath = path.join(tmpBase, `watch-harness-${Math.random().toString(16).slice(2)}.json`);
    const full: CredentialWatchHarnessConfig = {
      projectRoot: tmp,
      stateDir: adminStateDir(),
      runtimeRoot: path.join(repoRoot, "packages/agent-runtime"),
      project: adminProjectInfoForTokenSync(),
      ...config,
    };
    fs.writeFileSync(configPath, JSON.stringify(full));
    return configPath;
  }

  // The release binary runs the session and its watcher under Bun; Vitest
  // runs under Node. A Bun parent runs the harness source through `./bunw`,
  // and the production self-invocation starts the watcher with that same Bun.
  // A Bun that `./bunw` cannot provide fails the test; it never skips.
  type WatchRuntime = "node" | "bun";
  const WATCH_RUNTIMES: readonly WatchRuntime[] = ["node", "bun"];
  let bunChecked = false;

  function assertBunAvailable(): void {
    if (bunChecked) return;
    const result = childProcess.spawnSync(path.join(repoRoot, "bunw"), ["--version"], { cwd: repoRoot, encoding: "utf8", timeout: 120_000 });
    if (result.status !== 0) {
      throw new Error(`./bunw cannot provide Bun (status ${String(result.status)}): ${result.error?.message ?? result.stderr}`);
    }
    bunChecked = true;
  }

  async function startWatchParent(
    config: Omit<CredentialWatchHarnessConfig, "projectRoot" | "stateDir" | "runtimeRoot" | "project">,
    env: NodeJS.ProcessEnv,
    runtime: WatchRuntime = "node",
  ): Promise<WatchParent> {
    const configPath = writeHarnessConfig(config);
    if (runtime === "bun") assertBunAvailable();
    const [command, args] = runtime === "bun"
      ? [path.join(repoRoot, "bunw"), [CREDENTIAL_WATCH_HARNESS_ENTRY_SOURCE, "parent", configPath]]
      : [process.execPath, [...harnessArgv, "parent", configPath]];
    const child = childProcess.spawn(command, args, {
      cwd: repoRoot,
      env,
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stderr = "";
    let stdout = "";
    let exit: string | undefined;
    child.stderr?.on("data", (chunk) => {
      stderr += String(chunk);
    });
    child.stdout?.on("data", (chunk) => {
      stdout += String(chunk);
    });
    child.on("exit", (code, signal) => {
      exit = signal ?? String(code);
    });
    child.on("error", () => {});
    // Names the stage a stalled start reached: the parent's runtime marker,
    // its ready line, then the watcher's runtime marker before its pid.
    const stages = () => JSON.stringify({
      parentRuntime: fs.existsSync(`${configPath}.parent-runtime`),
      parentReady: stdout.includes("parent-ready"),
      watcherRuntime: fs.existsSync(`${configPath}.runtime`),
      parentExit: exit ?? "running",
      stdout,
      stderr,
    });
    const watcherPid = await waitForWatcherPid(configPath, () => `watch parent (${runtime}): ${stages()}`, () => exit !== undefined);
    // Both roles really ran under the runtime the test names.
    const ran = (suffix: string) => fs.readFileSync(`${configPath}.${suffix}`, "utf8").trim();
    expect({ parent: ran("parent-runtime"), watcher: ran("runtime") }).toEqual({ parent: runtime, watcher: runtime });
    return { child, configPath, watcherPid, send: (command) => child.stdin?.write(`${command}\n`) };
  }

  // The harness writes the watcher's own PID before it does anything else.
  // Ends early if the starting process has exited: no pid can follow then.
  async function waitForWatcherPid(configPath: string, diagnostics: () => string, starterGone: () => boolean = () => false): Promise<number> {
    const pidPath = `${configPath}.pid`;
    const started = () => fs.existsSync(pidPath) && /^\d+\n$/.test(fs.readFileSync(pidPath, "utf8"));
    await waitUntil(() => started() || starterGone(), 30_000);
    if (!started()) {
      throw new Error(`harness watcher never started: ${diagnostics()}`);
    }
    return Number(fs.readFileSync(pidPath, "utf8"));
  }

  // A foreground `runfree credential sync` run, as typed at a terminal: no
  // parent, no lifetime pipe, a process group of its own (the terminal's
  // foreground job). `--watch` makes it the manual watch.
  async function startForegroundSync(env: NodeJS.ProcessEnv, options: { watch: boolean }): Promise<number> {
    const configPath = writeHarnessConfig({ launch: "plan", initialSourceTruth: false });
    const syncEnv: NodeJS.ProcessEnv = { ...env, RUNFREE_CREDENTIAL_WATCH_HARNESS_CONFIG: configPath };
    delete syncEnv.RUNFREE_TOKEN_SYNC_LIFETIME_FD;
    delete syncEnv.RUNFREE_TOKEN_SYNC_WATCH_PARENT_PID;
    const child = childProcess.spawn(process.execPath, [
      ...harnessArgv, "--workspace", tmp, "credential", "sync", ...(options.watch ? ["--watch"] : []),
    ], { cwd: repoRoot, env: syncEnv, detached: true, stdio: "ignore" });
    child.on("error", () => {});
    return waitForWatcherPid(configPath, () => "foreground sync");
  }

  // Gone, or a zombie nobody has reaped yet: either way it runs nothing more.
  function processGone(pid: number): boolean {
    try {
      process.kill(pid, 0);
    } catch {
      return true;
    }
    const stat = childProcess.spawnSync("ps", ["-o", "stat=", "-p", String(pid)], { encoding: "utf8" }).stdout.trim();
    return stat === "" || stat.startsWith("Z");
  }

  async function waitUntil(predicate: () => boolean, timeoutMs: number): Promise<boolean> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (predicate()) return true;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    return predicate();
  }

  // A provider start by the given watcher (its parent), not by the seed sync.
  async function waitForProviderStart(provider: Provider, watcherPid: number, sub: string, item: string, timeoutMs = 30_000): Promise<ProviderEvent> {
    let found: ProviderEvent | undefined;
    await waitUntil(() => {
      found = provider.events().find((event) => event.kind === "start" && event.ppid === watcherPid && event.sub === sub && event.item === item);
      return found !== undefined;
    }, timeoutMs);
    if (!found) throw new Error(`provider ${sub} ${item} never started: ${JSON.stringify(provider.events())}`);
    return found;
  }

  function tokenWriteCount(logPath: string, tokenName: string): number {
    return proxyTokenWriteIndexes(logPath, tokenName).length;
  }

  function tokenRemovalCount(logPath: string, tokenName: string): number {
    return proxyTokenRemovalIndexes(logPath, tokenName).length;
  }

  function readReceiptNames(): string[] {
    if (!fs.existsSync(tokenReceiptsFilePath())) return [];
    const raw = JSON.parse(fs.readFileSync(tokenReceiptsFilePath(), "utf8")) as { receipts: Array<{ tokenName: string }> };
    return raw.receipts.map((receipt) => receipt.tokenName).sort();
  }

  // What a cancellation must leave exactly as it found it.
  function credentialSnapshot() {
    return {
      receipts: fs.existsSync(tokenReceiptsFilePath()) ? fs.readFileSync(tokenReceiptsFilePath(), "utf8") : undefined,
      status: fs.existsSync(tokenStatusFilePath()) ? fs.readFileSync(tokenStatusFilePath(), "utf8") : undefined,
    };
  }

  function githubOnePasswordPolicy(): void {
    writeFixtureRepo({
      hosts: ["api.github.com"],
      tokens: {
        github: { description: "GitHub token", credentials: [{ host: "api.github.com", header: "Authorization", scheme: "bearer" }] },
      },
    });
  }

  // Seeds a held value, its receipt and an `ok` status through an ordinary
  // in-process sync against the same scripted provider.
  async function seed(fakeDocker: { dockerLog: string; fakeBin: string }, providerBins: string[], extra: NodeJS.ProcessEnv = {}): Promise<void> {
    const seeded = await runAdmin(() => credentialSyncIntent(syncInput), {
      FAKE_DOCKER_LOG: fakeDocker.dockerLog,
      OP_SERVICE_ACCOUNT_TOKEN: "op-session",
      PATH: [fakeDocker.fakeBin, ...providerBins, process.env.PATH ?? ""].join(path.delimiter),
      ...extra,
    });
    expect(seeded.status, seeded.stderr).toBe(0);
  }

  // Waits out the cancellation bound and reports what is still running, so
  // one assertion shows cleanup and credential effects side by side.
  async function settleAfterCancellation(watcherPid: number, providerPids: number[]): Promise<{ watcherGone: boolean; providersRunning: number[] }> {
    await waitUntil(() => processGone(watcherPid) && providerPids.every(processGone), CANCELLATION_BOUND_MS);
    return { watcherGone: processGone(watcherPid), providersRunning: providerPids.filter((pid) => !processGone(pid)) };
  }

  async function oneTokenFixture(options: { ref?: string; refreshEverySeconds?: number } = {}) {
    githubOnePasswordPolicy();
    // Cache time 0: the watcher's first pass must start a provider to cancel.
    writeTokenConfig({ github: { source: "1password", cacheForSeconds: 0, ref: options.ref ?? "op://Private/GitHub/token", ...(options.refreshEverySeconds ? { refreshEverySeconds: options.refreshEverySeconds } : {}) } });
    const fakeDocker = installTokenSyncDockerFake();
    const op = installScriptedProvider("op");
    return { fakeDocker, op };
  }

  reproduction("ordinary session exit during an op read keeps the held credential, its receipt and its status", async () => {
    const { fakeDocker, op } = await oneTokenFixture();
    await seed(fakeDocker, [op.bin]);
    const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
    const before = credentialSnapshot();
    const writesBefore = tokenWriteCount(fakeDocker.dockerLog, "github");
    op.setMode("read", "hang");

    const parent = await startWatchParent({ launch: "runtime", initialSourceTruth: true }, harnessEnv(fakeDocker, socketPath, [op.bin]));
    const read = await waitForProviderStart(op, parent.watcherPid, "read", "GitHub");
    parent.send("stop");
    const cleanup = await settleAfterCancellation(parent.watcherPid, [read.pid]);

    reached();
    expect({
      ...cleanup,
      reads: op.events().filter((event) => event.kind === "start").length,
      removals: tokenRemovalCount(fakeDocker.dockerLog, "github"),
      writes: tokenWriteCount(fakeDocker.dockerLog, "github") - writesBefore,
      ...credentialSnapshot(),
    }).toEqual({ watcherGone: true, providersRunning: [], reads: 2, removals: 0, writes: 0, ...before });
  });

  reproduction("ordinary session exit during the op document get fallback keeps the held credential", async () => {
    const { fakeDocker, op } = await oneTokenFixture({ ref: "op://Private/AuthKey" });
    op.setMode("read", "fail-unmatched");
    op.setMode("document", "ok");
    await seed(fakeDocker, [op.bin]);
    const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
    const before = credentialSnapshot();
    op.setMode("document", "hang");

    const parent = await startWatchParent({ launch: "runtime", initialSourceTruth: true }, harnessEnv(fakeDocker, socketPath, [op.bin]));
    await waitForProviderStart(op, parent.watcherPid, "read", "AuthKey");
    const fallback = await waitForProviderStart(op, parent.watcherPid, "document", "AuthKey");
    parent.send("stop");
    const cleanup = await settleAfterCancellation(parent.watcherPid, [fallback.pid]);

    reached();
    expect({ ...cleanup, removals: tokenRemovalCount(fakeDocker.dockerLog, "github"), ...credentialSnapshot() })
      .toEqual({ watcherGone: true, providersRunning: [], removals: 0, ...before });
  });

  reproduction("ordinary session exit during an op read of a document reference starts no document fallback", async () => {
    const { fakeDocker, op } = await oneTokenFixture({ ref: "op://Private/AuthKey" });
    op.setMode("read", "fail-unmatched");
    op.setMode("document", "ok");
    await seed(fakeDocker, [op.bin]);
    const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
    const before = credentialSnapshot();
    const writesBefore = tokenWriteCount(fakeDocker.dockerLog, "github");
    op.setMode("read", "hang");

    const parent = await startWatchParent({ launch: "runtime", initialSourceTruth: true }, harnessEnv(fakeDocker, socketPath, [op.bin]));
    const read = await waitForProviderStart(op, parent.watcherPid, "read", "AuthKey");
    parent.send("stop");
    const cleanup = await settleAfterCancellation(parent.watcherPid, [read.pid]);

    reached();
    expect({
      ...cleanup,
      fallbacks: op.events().filter((event) => event.kind === "start" && event.ppid === parent.watcherPid && event.sub === "document").length,
      removals: tokenRemovalCount(fakeDocker.dockerLog, "github"),
      writes: tokenWriteCount(fakeDocker.dockerLog, "github") - writesBefore,
      ...credentialSnapshot(),
    }).toEqual({ watcherGone: true, providersRunning: [], fallbacks: 0, removals: 0, writes: 0, ...before });
  });

  reproduction("ordinary session exit during a later token's read leaves every token held", async () => {
    writeFixtureRepo(exampleTokenPolicy(["alpha", "beta"]));
    writeTokenConfig({
      alpha: { source: "1password", ref: "op://Private/Alpha/token", cacheForSeconds: 0 },
      beta: { source: "1password", ref: "op://Private/Beta/token", cacheForSeconds: 0 },
    });
    const fakeDocker = installTokenSyncDockerFake();
    const op = installScriptedProvider("op");
    await seed(fakeDocker, [op.bin]);
    const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
    const statusBefore = JSON.parse(credentialSnapshot().status ?? "{}") as Record<string, unknown>;
    const betaWritesBefore = tokenWriteCount(fakeDocker.dockerLog, "beta");
    op.setMode("read", "hang", "Beta");

    const parent = await startWatchParent({ launch: "runtime", initialSourceTruth: true }, harnessEnv(fakeDocker, socketPath, [op.bin]));
    const alpha = await waitForProviderStart(op, parent.watcherPid, "read", "Alpha");
    const beta = await waitForProviderStart(op, parent.watcherPid, "read", "Beta");
    parent.send("stop");
    const cleanup = await settleAfterCancellation(parent.watcherPid, [alpha.pid, beta.pid]);

    // The earlier token's completed write precedes the cancellation; nothing
    // after it may touch either token.
    reached();
    expect({
      ...cleanup,
      removals: tokenRemovalCount(fakeDocker.dockerLog, "alpha") + tokenRemovalCount(fakeDocker.dockerLog, "beta"),
      betaWrites: tokenWriteCount(fakeDocker.dockerLog, "beta") - betaWritesBefore,
      receipts: readReceiptNames(),
      betaStatus: (JSON.parse(credentialSnapshot().status ?? "{}") as Record<string, unknown>).beta,
    }).toEqual({ watcherGone: true, providersRunning: [], removals: 0, betaWrites: 0, receipts: ["alpha", "beta"], betaStatus: statusBefore.beta });
  });

  reproduction("EOF while provider ignores SIGTERM causes no revocation and bounded child cleanup", async () => {
    const { fakeDocker, op } = await oneTokenFixture();
    await seed(fakeDocker, [op.bin]);
    const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
    const before = credentialSnapshot();
    op.setMode("read", "ignore-term-fail");

    const parent = await startWatchParent({ launch: "runtime", initialSourceTruth: true }, harnessEnv(fakeDocker, socketPath, [op.bin]));
    const read = await waitForProviderStart(op, parent.watcherPid, "read", "GitHub");
    parent.send("stop");
    // The provider outlives SIGTERM by design; only the watcher's own bounded
    // KILL ends it inside the bound, before it can report a failure.
    const cleanup = await settleAfterCancellation(parent.watcherPid, [read.pid]);

    reached();
    expect({
      ...cleanup,
      completed: op.events().some((event) => event.kind === "end" && event.pid === read.pid),
      removals: tokenRemovalCount(fakeDocker.dockerLog, "github"),
      ...credentialSnapshot(),
    }).toEqual({ watcherGone: true, providersRunning: [], completed: false, removals: 0, ...before });
  });

  reproduction("a parent crash (lifetime EOF, no signal) during an op read stops the provider and changes nothing", async () => {
    const { fakeDocker, op } = await oneTokenFixture();
    await seed(fakeDocker, [op.bin]);
    const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
    const before = credentialSnapshot();
    op.setMode("read", "slow-fail");

    const parent = await startWatchParent({ launch: "runtime", initialSourceTruth: true }, harnessEnv(fakeDocker, socketPath, [op.bin]));
    const read = await waitForProviderStart(op, parent.watcherPid, "read", "GitHub");
    parent.send("crash");
    const cleanup = await settleAfterCancellation(parent.watcherPid, [read.pid]);

    reached();
    expect({
      ...cleanup,
      completed: op.events().some((event) => event.kind === "end" && event.pid === read.pid),
      removals: tokenRemovalCount(fakeDocker.dockerLog, "github"),
      ...credentialSnapshot(),
    }).toEqual({ watcherGone: true, providersRunning: [], completed: false, removals: 0, ...before });
  });

  // Node only: under Bun (still in 1.4.5) a socket on the inherited pipe emits no end
  // or close, so a pipe closed by a parent that stays alive wakes nothing.
  // There a deliberate stop is the stop protocol's SIGTERM, covered above.
  reproduction("lifetime EOF while the parent is still alive during an op read changes nothing", async () => {
    const { fakeDocker, op } = await oneTokenFixture();
    await seed(fakeDocker, [op.bin]);
    const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
    const before = credentialSnapshot();
    op.setMode("read", "slow-fail");

    // The real parent closes only the pipe: no signal, and its PID stays the
    // watcher's parent, so the pipe's end of file is the only stop cause.
    const parent = await startWatchParent({ launch: "plan", initialSourceTruth: true }, harnessEnv(fakeDocker, socketPath, [op.bin]));
    const read = await waitForProviderStart(op, parent.watcherPid, "read", "GitHub");
    parent.send("close-pipe");
    const cleanup = await settleAfterCancellation(parent.watcherPid, [read.pid]);

    reached();
    expect({
      ...cleanup,
      completed: op.events().some((event) => event.kind === "end" && event.pid === read.pid),
      removals: tokenRemovalCount(fakeDocker.dockerLog, "github"),
      ...credentialSnapshot(),
    }).toEqual({ watcherGone: true, providersRunning: [], completed: false, removals: 0, ...before });
    parent.send("exit");
  });

  for (const runtime of WATCH_RUNTIMES) {
    test(`a live PID that is not the watcher's parent (a recycled PID) stops the watcher before any read (${runtime})`, async () => {
      const { fakeDocker, op } = await oneTokenFixture();
      await seed(fakeDocker, [op.bin]);
      const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
      const before = credentialSnapshot();
      const writesBefore = tokenWriteCount(fakeDocker.dockerLog, "github");

      // This test process is alive, answers kill(pid, 0), and is not the
      // watcher's parent: the stand-in for a PID the kernel gave to another
      // process. The pipe stays open, so only the parent check can stop it.
      const parent = await startWatchParent({ launch: "plan", initialSourceTruth: true, parentPid: process.pid }, harnessEnv(fakeDocker, socketPath, [op.bin]), runtime);
      await waitUntil(() => processGone(parent.watcherPid), 30_000);

      expect({
        watcherGone: processGone(parent.watcherPid),
        reads: op.events().filter((event) => event.kind === "start" && event.ppid === parent.watcherPid).length,
        writes: tokenWriteCount(fakeDocker.dockerLog, "github") - writesBefore,
        ...credentialSnapshot(),
      }).toEqual({ watcherGone: true, reads: 0, writes: 0, ...before });
      parent.send("exit");
    }, 60_000);
  }

  function savedReceipts(): TokenResolutionReceipt[] {
    const raw = JSON.parse(fs.readFileSync(tokenReceiptsFilePath(), "utf8")) as { receipts: TokenResolutionReceipt[] };
    return raw.receipts.map(({ tokenName, sourceFingerprint, proxyStoreGeneration, resolvedAt }) => ({ tokenName, sourceFingerprint, proxyStoreGeneration, resolvedAt }));
  }

  // The session's own watcher, under the release binary's runtime: the Bun
  // session sends its receipts and closes their pipe (the watcher's
  // `readFileSync` on it must return), keeps the lifetime pipe open, and its
  // watcher sleeps a tick and then completes passes. A watcher blocked at its
  // first lifetime check, or on the receipt read, never writes.
  test("a Bun watcher with receipts completes passes while its Bun session lives", async () => {
    const { fakeDocker, op } = await oneTokenFixture({ refreshEverySeconds: 60 });
    await seed(fakeDocker, [op.bin]);
    const receipts = savedReceipts();
    expect(receipts.map((receipt) => receipt.tokenName)).toEqual(["github"]);
    const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
    const writesBefore = tokenWriteCount(fakeDocker.dockerLog, "github");

    // An unbounded watch: `--delay-first-sync` sleeps first, and each 50 ms
    // sleep advances the simulated clock by the full minute, so every pass
    // after a tick re-reads the source and writes it.
    const env = harnessEnv(fakeDocker, socketPath, [op.bin]);
    delete env.RUNFREE_TEST_TOKEN_SYNC_WATCH_ITERATIONS;
    const parent = await startWatchParent({ launch: "runtime", initialSourceTruth: false, receipts }, env, "bun");
    const wrote = await waitUntil(() => tokenWriteCount(fakeDocker.dockerLog, "github") >= writesBefore + 2, 30_000);

    expect({
      wrote,
      watcherAlive: !processGone(parent.watcherPid),
      finished: fs.existsSync(`${parent.configPath}.done`),
      log: watcherLogLines(),
    }).toEqual({ wrote: true, watcherAlive: true, finished: false, log: [`credential sync watch started (pid ${parent.watcherPid}, parent ${parent.child.pid})`] });
    parent.send("stop");
    expect(await settleAfterCancellation(parent.watcherPid, [])).toEqual({ watcherGone: true, providersRunning: [] });
  }, 60_000);

  // The session's watcher writes its stderr here (`--quiet`).
  function rawWatcherLogLines(): string[] {
    const logPath = path.join(adminProjectInfoForTokenSync().paths.stateDir, "token-auto-refresh.log");
    return fs.existsSync(logPath) ? fs.readFileSync(logPath, "utf8").split("\n").filter(Boolean) : [];
  }

  // The log lines without their timestamps.
  function watcherLogLines(): string[] {
    return rawWatcherLogLines().map(unstampWatchLine);
  }

  // A watcher that never ran a pass left an empty log. A quiet watch logs
  // only problems, plus one line when it starts and one when it stops.
  for (const runtime of WATCH_RUNTIMES) {
    test(`a quiet ${runtime} watcher logs only its start and its stop around a successful pass`, async () => {
      const { fakeDocker, op } = await oneTokenFixture();
      await seed(fakeDocker, [op.bin]);
      const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
      const writesBefore = tokenWriteCount(fakeDocker.dockerLog, "github");

      const parent = await startWatchParent({ launch: "runtime", initialSourceTruth: true }, harnessEnv(fakeDocker, socketPath, [op.bin]), runtime);
      expect(await waitUntil(() => fs.existsSync(`${parent.configPath}.done`), 30_000)).toBe(true);
      const parentPid = parent.child.pid;
      parent.send("stop");
      // `.done` is no proof the log is complete: Bun buffers console output
      // to a file, so the stop line can land after it. The watcher's exit
      // flushes it; wait for that event, not for time.
      expect(await waitUntil(() => processGone(parent.watcherPid), 30_000)).toBe(true);

      expect(tokenWriteCount(fakeDocker.dockerLog, "github")).toBeGreaterThan(writesBefore);
      expect(watcherLogLines()).toEqual([
        `credential sync watch started (pid ${parent.watcherPid}, parent ${parentPid})`,
        "credential sync watch stopped: finished",
      ]);
      // The log file is not a terminal, so every line carries its time.
      for (const line of rawWatcherLogLines()) expect(line).toMatch(WATCH_LOG_STAMP);
    }, 60_000);
  }

  // The session exits while its watcher sleeps: a clean exit and a crash, under
  // both runtimes. Under Node the pipe's end of file wakes the watcher; under
  // Bun the parent poll does, within about a second. The proof is causal, not
  // a wall-clock bound (which failed on a loaded host): the watcher sleeps
  // 120 s between passes, so stopping with a stop cause and no new provider
  // read shows the session's end woke it. The 60 s wait only guards a hang.
  for (const runtime of WATCH_RUNTIMES) {
    for (const ending of ["exit", "crash"] as const) {
      test(`a sleeping ${runtime} watcher stops on its session's ${ending} before its next pass and writes nothing after it`, async () => {
        const { fakeDocker, op } = await oneTokenFixture({ refreshEverySeconds: 60 });
        await seed(fakeDocker, [op.bin]);
        const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
        const writesBefore = tokenWriteCount(fakeDocker.dockerLog, "github");

        // The first, source-truth pass writes; the watcher then sleeps far
        // longer than the hang guard below.
        const env = harnessEnv(fakeDocker, socketPath, [op.bin], { RUNFREE_TEST_TOKEN_SYNC_WATCH_SLEEP_MS: "120000" });
        delete env.RUNFREE_TEST_TOKEN_SYNC_WATCH_ITERATIONS;
        const parent = await startWatchParent({ launch: "runtime", initialSourceTruth: true }, env, runtime);
        expect(await waitUntil(() => tokenWriteCount(fakeDocker.dockerLog, "github") === writesBefore + 1, 30_000)).toBe(true);
        const readsAtEnd = op.events().filter((event) => event.kind === "start" && event.ppid === parent.watcherPid).length;
        parent.send(ending);
        const gone = await waitUntil(() => processGone(parent.watcherPid), 60_000);

        expect({
          gone,
          reads: op.events().filter((event) => event.kind === "start" && event.ppid === parent.watcherPid).length,
          writes: tokenWriteCount(fakeDocker.dockerLog, "github") - writesBefore,
        }).toEqual({ gone: true, reads: readsAtEnd, writes: 1 });
        // Under Bun the pipe wakes nothing, so only the parent check can stop it.
        const stopCauses = runtime === "bun" ? ["parent-gone"] : ["parent-gone", "lifetime-closed"];
        expect(stopCauses.map((cause) => `credential sync watch stopped: ${cause}`)).toContain(watcherLogLines().at(-1));
      }, 120_000);
    }
  }

  reproduction("a process-group SIGTERM without lifetime EOF during an op read changes nothing", async () => {
    const { fakeDocker, op } = await oneTokenFixture();
    await seed(fakeDocker, [op.bin]);
    const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
    const before = credentialSnapshot();
    op.setMode("read", "hang");

    const parent = await startWatchParent({ launch: "runtime", initialSourceTruth: true }, harnessEnv(fakeDocker, socketPath, [op.bin]));
    const read = await waitForProviderStart(op, parent.watcherPid, "read", "GitHub");
    // The parent stays alive and keeps the pipe open (a host shutdown or a
    // user signalling the session's group). The watcher shares its parent's
    // group, so the signal reaches the provider and the watcher together; the
    // provider gets it first, the harder order.
    process.kill(read.pid, "SIGTERM");
    process.kill(parent.watcherPid, "SIGTERM");
    const cleanup = await settleAfterCancellation(parent.watcherPid, [read.pid]);
    parent.send("exit");

    reached();
    expect({ ...cleanup, removals: tokenRemovalCount(fakeDocker.dockerLog, "github"), ...credentialSnapshot() })
      .toEqual({ watcherGone: true, providersRunning: [], removals: 0, ...before });
  });

  reproduction("an interrupted manual credential sync --watch (no lifetime pipe) during an op read changes nothing", async () => {
    const { fakeDocker, op } = await oneTokenFixture({ refreshEverySeconds: 60 });
    await seed(fakeDocker, [op.bin]);
    const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
    const before = credentialSnapshot();
    op.setMode("read", "hang");

    // The first iteration finds the token current; the next one, a simulated
    // minute later, reads it.
    const watcherPid = await startForegroundSync(harnessEnv(fakeDocker, socketPath, [op.bin], { RUNFREE_TEST_TOKEN_SYNC_WATCH_ITERATIONS: "3" }), { watch: true });
    const read = await waitForProviderStart(op, watcherPid, "read", "GitHub");
    // Ctrl-C at the terminal: SIGINT to the foreground process group.
    process.kill(-watcherPid, "SIGINT");
    const cleanup = await settleAfterCancellation(watcherPid, [read.pid]);

    reached();
    expect({ ...cleanup, removals: tokenRemovalCount(fakeDocker.dockerLog, "github"), ...credentialSnapshot() })
      .toEqual({ watcherGone: true, providersRunning: [], removals: 0, ...before });
  });

  reproduction("ordinary session exit during a command source run keeps the held credential", async () => {
    githubOnePasswordPolicy();
    const fakeDocker = installTokenSyncDockerFake();
    const gh = installScriptedProvider("gh");
    expect((await runAdmin(() => sourceAddCommandIntent({
      name: "github-cli",
      replaceSource: false,
      command: ["gh", "auth", "token"],
    }), { PATH: gh.bin })).status).toBe(0);
    writeTokenConfig({ github: { source: "named", name: "github-cli" } });
    await seed(fakeDocker, [gh.bin]);
    const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
    const before = credentialSnapshot();
    gh.setMode("command", "hang");

    const parent = await startWatchParent({ launch: "runtime", initialSourceTruth: true }, harnessEnv(fakeDocker, socketPath, [gh.bin]));
    const run = await waitForProviderStart(gh, parent.watcherPid, "command", "gh");
    parent.send("stop");
    const cleanup = await settleAfterCancellation(parent.watcherPid, [run.pid]);

    reached();
    expect({ ...cleanup, removals: tokenRemovalCount(fakeDocker.dockerLog, "github"), ...credentialSnapshot() })
      .toEqual({ watcherGone: true, providersRunning: [], removals: 0, ...before });
  });

  reproduction("an in-flight token write cut off by session exit is not compensated by a deletion", async () => {
    const { fakeDocker, op } = await oneTokenFixture({ refreshEverySeconds: 60 });
    await seed(fakeDocker, [op.bin]);
    const { socketPath, heldWrite } = await startDockerBridge(fakeDocker.fakeBin, { holdTokenWrites: true });
    const writesBefore = tokenWriteCount(fakeDocker.dockerLog, "github");

    // A refresh pass (not the first source-truth pass): the read succeeds and
    // the write reaches the proxy, but its client has not returned yet.
    const parent = await startWatchParent({ launch: "runtime", initialSourceTruth: false }, harnessEnv(fakeDocker, socketPath, [op.bin]));
    await heldWrite;
    expect(tokenWriteCount(fakeDocker.dockerLog, "github")).toBe(writesBefore + 1);
    parent.send("stop");
    // The remote write completes and its client may still be waiting; a stop
    // that lets the client return sees success, one that killed it sees an
    // unknown outcome. Neither is a provider failure.
    await new Promise((resolve) => setTimeout(resolve, 500));
    releaseHeldWrites?.();
    const cleanup = await settleAfterCancellation(parent.watcherPid, []);

    reached();
    expect({ ...cleanup, removals: tokenRemovalCount(fakeDocker.dockerLog, "github"), receipts: readReceiptNames() })
      .toEqual({ watcherGone: true, providersRunning: [], removals: 0, receipts: ["github"] });
  });

  reproduction("Ctrl-C during a foreground one-shot credential sync's op read keeps the held credential", async () => {
    const { fakeDocker, op } = await oneTokenFixture();
    await seed(fakeDocker, [op.bin]);
    const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
    const before = credentialSnapshot();
    op.setMode("read", "hang");

    // `runfree credential sync` at a terminal: the same F08 path without any
    // watcher. The CLI's own SIGINT handler cannot run while `spawnSync`
    // blocks, so the deletion lands before it does.
    const syncPid = await startForegroundSync(harnessEnv(fakeDocker, socketPath, [op.bin]), { watch: false });
    const read = await waitForProviderStart(op, syncPid, "read", "GitHub");
    process.kill(-syncPid, "SIGINT");
    const cleanup = await settleAfterCancellation(syncPid, [read.pid]);

    reached();
    expect({ ...cleanup, removals: tokenRemovalCount(fakeDocker.dockerLog, "github"), ...credentialSnapshot() })
      .toEqual({ watcherGone: true, providersRunning: [], removals: 0, ...before });
  });

  reproduction("Ctrl-C at a manual credential sync --watch during an in-flight token write is not compensated by a deletion", async () => {
    const { fakeDocker, op } = await oneTokenFixture({ refreshEverySeconds: 60 });
    await seed(fakeDocker, [op.bin]);
    const { socketPath, heldWrite } = await startDockerBridge(fakeDocker.fakeBin, { holdTokenWrites: true });
    const writesBefore = tokenWriteCount(fakeDocker.dockerLog, "github");

    // The terminal's SIGINT reaches the whole foreground group, the Docker
    // client of the in-flight write included, whatever the session stop
    // protocol does. Its failure is an unknown outcome, never a removal.
    const watcherPid = await startForegroundSync(harnessEnv(fakeDocker, socketPath, [op.bin], { RUNFREE_TEST_TOKEN_SYNC_WATCH_ITERATIONS: "3" }), { watch: true });
    await heldWrite;
    expect(tokenWriteCount(fakeDocker.dockerLog, "github")).toBe(writesBefore + 1);
    process.kill(-watcherPid, "SIGINT");
    await new Promise((resolve) => setTimeout(resolve, 500));
    releaseHeldWrites?.();
    const cleanup = await settleAfterCancellation(watcherPid, []);

    reached();
    expect({ ...cleanup, removals: tokenRemovalCount(fakeDocker.dockerLog, "github"), receipts: readReceiptNames() })
      .toEqual({ watcherGone: true, providersRunning: [], removals: 0, receipts: ["github"] });
  });

  // Behavior that must not change: genuine provider failures while the
  // parent is alive, through the same subprocess harness.

  test("a genuine nonzero exit with empty stderr while the parent is alive still revokes", async () => {
    const { fakeDocker, op } = await oneTokenFixture();
    await seed(fakeDocker, [op.bin]);
    const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
    op.setMode("read", "fail-empty");

    const parent = await startWatchParent({ launch: "runtime", initialSourceTruth: true }, harnessEnv(fakeDocker, socketPath, [op.bin]));
    expect(await waitUntil(() => fs.existsSync(`${parent.configPath}.done`), 30_000)).toBe(true);
    parent.send("stop");

    expect(tokenRemovalCount(fakeDocker.dockerLog, "github")).toBeGreaterThanOrEqual(1);
    expect(readReceiptNames()).toEqual([]);
    expect(readTokenStatus().github).toMatchObject({ ok: false, state: "failed", message: "op read failed" });
  }, 60_000);

  test("an op read timeout while the parent is alive keeps the receipt-proven value as stale", async () => {
    const { fakeDocker, op } = await oneTokenFixture({ refreshEverySeconds: 60 });
    await seed(fakeDocker, [op.bin]);
    const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
    op.setMode("read", "hang");

    // Long enough for a loaded host to start the script, far short of its 30 s hang.
    const parent = await startWatchParent(
      { launch: "runtime", initialSourceTruth: false },
      harnessEnv(fakeDocker, socketPath, [op.bin], { RUNFREE_TEST_OP_READ_TIMEOUT_MS: "3000" }),
    );
    const read = await waitForProviderStart(op, parent.watcherPid, "read", "GitHub");
    expect(await waitUntil(() => fs.existsSync(`${parent.configPath}.done`), 30_000)).toBe(true);
    expect(await waitUntil(() => processGone(read.pid), 5_000)).toBe(true);
    parent.send("stop");

    expect(tokenRemovalCount(fakeDocker.dockerLog, "github")).toBe(0);
    expect(readReceiptNames()).toEqual(["github"]);
    expect(readTokenStatus().github).toMatchObject({ ok: false, state: "stale" });
    expect(readTokenStatus().github.message).toContain("op read timed out");
  }, 60_000);

  test("a provider killed by its own signal while the parent is alive keeps its definitive classification", async () => {
    const { fakeDocker, op } = await oneTokenFixture();
    await seed(fakeDocker, [op.bin]);
    const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
    op.setMode("read", "self-term");

    const parent = await startWatchParent({ launch: "runtime", initialSourceTruth: true }, harnessEnv(fakeDocker, socketPath, [op.bin]));
    expect(await waitUntil(() => fs.existsSync(`${parent.configPath}.done`), 30_000)).toBe(true);
    parent.send("stop");

    // The provider died of its own signal (no `end`); the watcher's lifetime
    // never ended, so this is a provider failure, not host cancellation.
    const reads = op.events().filter((event) => event.kind === "start" && event.ppid === parent.watcherPid);
    expect(reads.length).toBeGreaterThanOrEqual(1);
    expect(op.events().some((event) => event.kind === "end" && reads.some((read) => read.pid === event.pid))).toBe(false);
    expect(tokenRemovalCount(fakeDocker.dockerLog, "github")).toBeGreaterThanOrEqual(1);
    expect(readReceiptNames()).toEqual([]);
    expect(readTokenStatus().github).toMatchObject({ ok: false, state: "failed", message: "op read failed" });
  }, 60_000);

  test("definitive revocation still deletes", async () => {
    const { fakeDocker, op } = await oneTokenFixture();
    await seed(fakeDocker, [op.bin]);
    const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
    op.setMode("read", "fail-not-found");

    // The watcher's detached first pass keeps a value it merely cannot read,
    // but a classified definitive failure is how a revocation shows.
    const parent = await startWatchParent({ launch: "runtime", initialSourceTruth: true }, harnessEnv(fakeDocker, socketPath, [op.bin]));
    expect(await waitUntil(() => fs.existsSync(`${parent.configPath}.done`), 30_000)).toBe(true);
    parent.send("stop");

    // The first pass removes it; the watch's retry of the failed source may
    // remove the already absent file once more.
    expect(tokenRemovalCount(fakeDocker.dockerLog, "github")).toBeGreaterThanOrEqual(1);
    expect(readReceiptNames()).toEqual([]);
    expect(readTokenStatus().github).toMatchObject({ ok: false, state: "failed" });
    expect(readTokenStatus().github.message).toContain("isn't an item");
  }, 60_000);

  test("cancelled source preserves byte-identical receipt", async () => {
    // A JWT source: the watcher's cancellation reaches the private key's read.
    writeFixtureRepo({
      hosts: ["api.appstoreconnect.apple.com"],
      tokens: {
        "appstore-connect": {
          description: "App Store Connect token",
          credentials: [{ host: "api.appstoreconnect.apple.com", header: "Authorization", scheme: "bearer" }],
        },
      },
    });
    const fakeDocker = installTokenSyncDockerFake();
    const op = installScriptedProvider("op");
    const { privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    fs.writeFileSync(path.join(op.dir, "pem"), privateKey.export({ format: "pem", type: "pkcs8" }).toString());
    op.setMode("read", "pem");
    const opEnv = { OP_SERVICE_ACCOUNT_TOKEN: "op-session", PATH: [fakeDocker.fakeBin, op.bin, process.env.PATH ?? ""].join(path.delimiter) };
    expect((await runAdmin(() => sourceAddJwtIntent({
      name: "appstore-connect-jwt",
      replaceSource: false,
      alg: "ES256",
      privateKeyRef: "op://Private/AuthKey_KEY123",
      ttl: "19m",
      claims: ["iss=ISSUER123", "aud=appstoreconnect-v1"],
      headers: ["kid=KEY123"],
    }), opEnv)).status).toBe(0);
    writeTokenConfig({ "appstore-connect": { source: "named", name: "appstore-connect-jwt" } });
    await seed(fakeDocker, [op.bin]);
    const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
    const receiptsBefore = fs.readFileSync(tokenReceiptsFilePath());
    const statusBefore = fs.readFileSync(tokenStatusFilePath());
    op.setMode("read", "hang");

    const parent = await startWatchParent({ launch: "runtime", initialSourceTruth: true }, harnessEnv(fakeDocker, socketPath, [op.bin]));
    const keyRead = await waitForProviderStart(op, parent.watcherPid, "read", "AuthKey_KEY123");
    parent.send("stop");
    const cleanup = await settleAfterCancellation(parent.watcherPid, [keyRead.pid]);

    expect(cleanup).toEqual({ watcherGone: true, providersRunning: [] });
    expect(fs.readFileSync(tokenReceiptsFilePath()).equals(receiptsBefore)).toBe(true);
    expect(fs.readFileSync(tokenStatusFilePath()).equals(statusBefore)).toBe(true);
    expect(tokenRemovalCount(fakeDocker.dockerLog, "appstore-connect")).toBe(0);
  }, 60_000);

  test("next warm launch does not re-read due to cancellation damage", async () => {
    const { fakeDocker, op } = await oneTokenFixture();
    await seed(fakeDocker, [op.bin]);
    const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
    op.setMode("read", "hang");
    const parent = await startWatchParent({ launch: "runtime", initialSourceTruth: true }, harnessEnv(fakeDocker, socketPath, [op.bin]));
    const read = await waitForProviderStart(op, parent.watcherPid, "read", "GitHub");
    parent.send("stop");
    expect(await settleAfterCancellation(parent.watcherPid, [read.pid])).toEqual({ watcherGone: true, providersRunning: [] });
    const readsBefore = op.events().filter((event) => event.kind === "start").length;
    const writesBefore = tokenWriteCount(fakeDocker.dockerLog, "github");

    // The next launch's receipt-gated preparation: the receipt and the held
    // value the cancelled watch left behind still prove the token current.
    selectEffectiveControlsFromProjectPolicy();
    const warm = await runAdmin(async () => {
      prepareRuntimeTokenSources({ mode: "convergence" });
      await credentialSyncIntent({ ...syncInput, verbose: true, mode: "startup-convergence" });
    }, { FAKE_DOCKER_LOG: fakeDocker.dockerLog, OP_SERVICE_ACCOUNT_TOKEN: "op-session", PATH: [fakeDocker.fakeBin, op.bin, process.env.PATH ?? ""].join(path.delimiter) });

    expect(warm.status, warm.stderr).toBe(0);
    expect(op.events().filter((event) => event.kind === "start").length).toBe(readsBefore);
    expect(tokenWriteCount(fakeDocker.dockerLog, "github")).toBe(writesBefore);
    expect(tokenRemovalCount(fakeDocker.dockerLog, "github")).toBe(0);
  }, 60_000);

  test("retry after interrupted watch succeeds", async () => {
    const { fakeDocker, op } = await oneTokenFixture();
    await seed(fakeDocker, [op.bin]);
    const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
    op.setMode("read", "hang");
    const interrupted = await startWatchParent({ launch: "runtime", initialSourceTruth: true }, harnessEnv(fakeDocker, socketPath, [op.bin]));
    const read = await waitForProviderStart(op, interrupted.watcherPid, "read", "GitHub");
    interrupted.send("stop");
    expect(await settleAfterCancellation(interrupted.watcherPid, [read.pid])).toEqual({ watcherGone: true, providersRunning: [] });
    const [receiptBefore] = JSON.parse(fs.readFileSync(tokenReceiptsFilePath(), "utf8")).receipts as Array<{ resolvedAt: number }>;
    const writesBefore = tokenWriteCount(fakeDocker.dockerLog, "github");

    // Nothing the interrupted watch held (its locks, its providers) is in the
    // way of the next session's watcher.
    op.setMode("read", "ok");
    const next = await startWatchParent({ launch: "runtime", initialSourceTruth: true }, harnessEnv(fakeDocker, socketPath, [op.bin]));
    expect(await waitUntil(() => fs.existsSync(`${next.configPath}.done`), 30_000)).toBe(true);
    next.send("stop");

    expect(tokenWriteCount(fakeDocker.dockerLog, "github")).toBe(writesBefore + 1);
    expect(readTokenStatus().github).toMatchObject({ ok: true, state: "ok" });
    const [receiptAfter] = JSON.parse(fs.readFileSync(tokenReceiptsFilePath(), "utf8")).receipts as Array<{ resolvedAt: number }>;
    expect(receiptAfter.resolvedAt).toBeGreaterThan(receiptBefore.resolvedAt);
  }, 60_000);

  test("a session exit leaves a peer session's watcher and the held credential intact", async () => {
    const { fakeDocker, op } = await oneTokenFixture({ refreshEverySeconds: 60 });
    await seed(fakeDocker, [op.bin]);
    const { socketPath } = await startDockerBridge(fakeDocker.fakeBin);
    // The peer's watcher waits for its next refresh (a long real sleep here).
    const peerEnv = harnessEnv(fakeDocker, socketPath, [op.bin], { RUNFREE_TEST_TOKEN_SYNC_WATCH_SLEEP_MS: "30000" });
    const peer = await startWatchParent({ launch: "runtime", initialSourceTruth: false }, peerEnv);
    // The exiting session's watcher is mid-read when its session ends.
    op.setMode("read", "hang");
    const exiting = await startWatchParent({ launch: "runtime", initialSourceTruth: true }, harnessEnv(fakeDocker, socketPath, [op.bin]));
    const read = await waitForProviderStart(op, exiting.watcherPid, "read", "GitHub");
    const before = credentialSnapshot();
    exiting.send("stop");
    const cleanup = await settleAfterCancellation(exiting.watcherPid, [read.pid]);

    expect({ ...cleanup, peerRunning: !processGone(peer.watcherPid), removals: tokenRemovalCount(fakeDocker.dockerLog, "github"), ...credentialSnapshot() })
      .toEqual({ watcherGone: true, providersRunning: [], peerRunning: true, removals: 0, ...before });
    peer.send("stop");
  }, 60_000);

  for (const kill of ["SIGKILL", "timeout"] as const) {
    test(`a token write whose client ended by ${kill} removes nothing and makes the next pass re-read the source`, async () => {
      const { fakeDocker, op } = await oneTokenFixture();
      await seed(fakeDocker, [op.bin]);
      const writesBefore = tokenWriteCount(fakeDocker.dockerLog, "github");
      const env = { FAKE_DOCKER_LOG: fakeDocker.dockerLog, OP_SERVICE_ACCOUNT_TOKEN: "op-session", PATH: [fakeDocker.fakeBin, op.bin, process.env.PATH ?? ""].join(path.delimiter) };

      const killed = await runAdmin(() => credentialSyncIntent(syncInput), { ...env, FAKE_DOCKER_TOKEN_WRITE_KILL: kill });

      expect(killed.status).not.toBe(0);
      expect(killed.stderr).toContain("its outcome is unknown and the next sync re-reads it");
      expect(tokenWriteCount(fakeDocker.dockerLog, "github")).toBe(writesBefore + 1);
      expect(tokenRemovalCount(fakeDocker.dockerLog, "github")).toBe(0);
      // The status is left as it was; only the receipt stops claiming the value.
      expect(readTokenStatus().github).toMatchObject({ ok: true, state: "ok" });
      expect(readReceiptNames()).toEqual([]);

      // Reclaim: the next launch's receipt-gated preparation finds the token
      // unproven, re-reads it before the lock, and the locked sync writes it.
      const readsBefore = op.events().filter((event) => event.kind === "start").length;
      selectEffectiveControlsFromProjectPolicy();
      const warm = await runAdmin(async () => {
        prepareRuntimeTokenSources({ mode: "convergence" });
        await credentialSyncIntent({ ...syncInput, mode: "startup-convergence" });
      }, env);
      expect(warm.status, warm.stderr).toBe(0);
      expect(op.events().filter((event) => event.kind === "start").length).toBe(readsBefore + 1);
      expect(tokenWriteCount(fakeDocker.dockerLog, "github")).toBe(writesBefore + 2);
      expect(readReceiptNames()).toEqual(["github"]);
    }, 60_000);
  }

  // Last in the block: a reproduction is only evidence of the defect if its
  // harness reached the effect it asserts on.
  test("every cancellation reproduction that ran reached its effect assertion", () => {
    expect([...reproductionProgress].filter(([, done]) => !done).map(([name]) => name)).toEqual([]);
  });
});
