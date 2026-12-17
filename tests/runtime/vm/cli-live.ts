// The real built CLI on the VM backend, for the CLI-level live tests (VM
// runtime plan WP6.6; spec §14, VM-T-2). Every step a test takes is a
// `runfree` command run by the compiled binary with `RUNFREE_BACKEND=vm`,
// exactly as a developer runs it:
//
//   dist/runfree (built after `make vm-parts`, so its compiled-in parts
//   manifest names those parts) ─▶ copied to <root>/prefix/bin/runfree,
//   beside a copy of the parts (<root>/prefix/libexec/runfree/<version>/)
//     ─▶ run in a fresh project (<root>/p, a one-commit Git repo) with a
//        fresh HOME and fresh XDG roots (<root>/x/…), so the project's state,
//        its proxy CA (D37: the CLI creates it) and its converted disk are
//        this run's alone
//
// Test-only glue (each marked where it is made):
//   - the project image replaces Claude Code's real binary with a stand-in
//     (STAND_IN below; never a production artifact). The stand-in runs a
//     headless prompt as a shell script, and in an interactive session it
//     holds the session open and runs probe scripts the test drops into the
//     workspace share: the VM analogue of the Docker suite's `docker exec`,
//     with the agent's own uid, environment and proxy;
//   - interactive sessions get their terminal from util-linux `script`;
//   - the startup approvals are taken from the CLI's own refusal lines, as
//     the Docker live fixture does, and approved with the printed commands.
//
// Credentials: none. The only credential values are placeholders the test
// makes up and passes in the host environment (`--from-env`).

import childProcess, { type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { projectHash } from "../../../packages/cli/src/project-identity.ts";
import { projectCaPaths } from "../../../packages/cli/src/vm/projectd/proxy-authority.ts";
import { type ProjectdPaths, projectdPaths } from "../../../packages/cli/src/vm/projectd/state.ts";
import { cmdline, childPids, devPartsDir, devPartsManifest, fixtureTmpRoot, processAlive, processesMentioning, REPO_ROOT, VM_FIXTURE_PREFIX, waitFor } from "./fixture.ts";

/** `pnpm run build:bin` output; `make test-runtime-vm` builds it after `make vm-parts`. */
export const CLI_BINARY = path.join(REPO_ROOT, "dist/runfree");
const PARTS_MODULE = path.join(REPO_ROOT, "packages/cli/src/vm/parts-manifest.generated.ts");
const CAPTURE_MAX_BYTES = 16 * 1024 * 1024;
const DEFAULT_COMMAND_TIMEOUT_MS = 10 * 60_000;

/** Where the stand-in keeps its records, relative to the project root (the guest's /workspace). */
export const STAND_IN_DIR = ".rf";

/**
 * Test stand-in for `/usr/local/libexec/runfree/claude-real` (the target of
 * the image's pinned Claude launcher). Not a production artifact.
 *
 *   every launch     appends its argv to .rf/argv
 *   --resume         prints `standin-resumed`, exits 0
 *   headless (stdin not a terminal): runs the prompt as a shell script, its
 *                    output to .rf/run.out, then prints a Claude stream-json
 *                    success result
 *   interactive      writes the Claude session registry entry `resume` reads
 *                    (~/.claude/sessions/<pid>.json) and, as the real CLI
 *                    does after the first message, the saved conversation
 *                    (~/.claude/projects/<cwd>/<id>.jsonl) that `resume`
 *                    requires before it offers a row; with .rf/hold present,
 *                    serves 127.0.0.1:3000 (HTTP) and :5901 (an RFB banner),
 *                    records its conversation id in .rf/held, and runs each
 *                    .rf/s/<conversation id>/cmd/<name>.sh it finds, output to
 *                    out/<name> (last line `exit=<status>`); otherwise exits
 *                    with the code in .rf/exit (default 0)
 */
export const STAND_IN = `#!/bin/sh
# Runfree VM live-test stand-in for claude-real. Not a production artifact.
rf=/workspace/${STAND_IN_DIR}
mkdir -p "$rf"
printf '%s\\n' "$*" >> "$rf/argv"
sid=""
prev=""
for a in "$@"; do
  [ "$prev" = "--session-id" ] && sid=$a
  prev=$a
done
case " $* " in *" --resume "*) echo standin-resumed; exit 0 ;; esac
if [ ! -t 0 ]; then
  sh -s > "$rf/run.out" 2>&1
  printf '{"type":"result","subtype":"success","is_error":false,"result":"script exited %s"}\\n' "$?"
  exit 0
fi
if [ -n "$sid" ]; then
  mkdir -p "$HOME/.claude/sessions"
  now=$(date +%s%3N)
  printf '{"pid":%s,"sessionId":"%s","cwd":"/workspace","procStart":"%s","startedAt":%s,"updatedAt":%s}\\n' "$$" "$sid" "$(cut -d' ' -f22 /proc/$$/stat)" "$now" "$now" > "$HOME/.claude/sessions/$$.json"
  transcript_dir="\${CLAUDE_CONFIG_DIR:-$HOME/.claude}/projects/$(printf '%s' "$PWD" | sed 's/[^A-Za-z0-9]/-/g')"
  mkdir -p "$transcript_dir"
  printf '{"type":"user","sessionId":"%s"}\\n' "$sid" > "$transcript_dir/$sid.jsonl"
fi
echo standin-interactive
if [ -e "$rf/hold" ]; then
  mkdir -p "$rf/www" && echo "guest-http-ok" > "$rf/www/index.html"
  python3 -m http.server --bind 127.0.0.1 --directory "$rf/www" 3000 > /dev/null 2>&1 &
  python3 - > /dev/null 2>&1 <<'PY' &
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 5901))
s.listen()
while True:
    c, _ = s.accept()
    c.sendall(b"RFB 003.008\\n")
    c.close()
PY
  me="$rf/s/\${sid:-$$}"
  mkdir -p "$me/cmd" "$me/out"
  echo "\${sid:-$$}" >> "$rf/held"
  while :; do
    for f in "$me"/cmd/*.sh; do
      [ -e "$f" ] || continue
      n=$(basename "$f" .sh)
      mv "$f" "$me/cmd/$n.run" || continue
      ( sh "$me/cmd/$n.run" > "$me/out/$n.tmp" 2>&1; echo "exit=$?" >> "$me/out/$n.tmp"; mv "$me/out/$n.tmp" "$me/out/$n" ) &
    done
    sleep 0.2
  done
fi
exit "$(cat "$rf/exit" 2>/dev/null || echo 0)"
`;

const STAND_IN_FILE = "rf-standin.sh";
const STAND_IN_DOCKERFILE = [
  "",
  "USER root",
  `COPY ${STAND_IN_FILE} /usr/local/libexec/runfree/claude-real`,
  "RUN chmod 0755 /usr/local/libexec/runfree/claude-real",
  "USER agent",
  "",
].join("\n");

export type CliResult = Readonly<{ status: number; stdout: string; stderr: string; output: string }>;

/** Bounded one-line rendering of command output for a failure message. */
export function shown(result: CliResult | string, limit = 3000): string {
  const text = typeof result === "string" ? result : `exit ${result.status}: ${result.output}`;
  const flat = text.replace(/\u001b\[[0-9;]*m/g, "").replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, " ");
  return flat.length <= limit ? flat : `${flat.slice(0, limit / 4)} … ${flat.slice(flat.length - (3 * limit) / 4)}`;
}

/** The binary `make test-runtime-vm` built; refuses a missing or stale one (it would trust other parts). */
function builtCli(): string {
  devPartsManifest();
  let built: fs.Stats;
  try {
    built = fs.statSync(CLI_BINARY);
  } catch {
    throw new Error(`no ${CLI_BINARY}: run \`${SUITE_TARGET}\` (it writes the parts manifest, then runs \`pnpm run build:bin\`)`);
  }
  if (built.mtimeMs < fs.statSync(PARTS_MODULE).mtimeMs) {
    throw new Error(`${CLI_BINARY} is older than the parts manifest it must carry: run \`${SUITE_TARGET}\``);
  }
  return CLI_BINARY;
}

/** `<prefix>/bin/runfree` (a copy of `binary`) beside a copy of the parts under `version`. */
export function installCli(prefix: string, binary: string, version = devPartsManifest().version): string {
  const bin = path.join(prefix, "bin");
  fs.mkdirSync(bin, { recursive: true, mode: 0o755 });
  const dest = path.join(prefix, "libexec/runfree", version);
  fs.mkdirSync(path.dirname(dest), { recursive: true, mode: 0o755 });
  fs.cpSync(devPartsDir(), dest, { recursive: true });
  // Copied, then renamed into place: a running daemon keeps its old inode.
  const tmp = path.join(bin, ".runfree.new");
  fs.copyFileSync(binary, tmp);
  fs.chmodSync(tmp, 0o755);
  fs.renameSync(tmp, path.join(bin, "runfree"));
  childProcess.execFileSync("chmod", ["-R", "go-w", prefix]);
  return path.join(bin, "runfree");
}

/**
 * A CLI of another Runfree build (OLD-2, VM-PD-7): this tree with another
 * version label, compiled the way `pnpm run build:bin` compiles. Built from a
 * copy of packages/cli under `work` (the two generated version constants
 * patched there); the checkout itself is never edited. Its parts are this
 * tree's, under its own version folder (`installCli(..., version)`).
 */
export function buildOtherCli(work: string, version: string): string {
  const src = path.join(work, "src");
  const cli = path.join(src, "packages/cli");
  fs.mkdirSync(cli, { recursive: true });
  for (const entry of ["src", "package.json", "tsconfig.json"]) fs.cpSync(path.join(REPO_ROOT, "packages/cli", entry), path.join(cli, entry), { recursive: true });
  for (const entry of ["node_modules", "scripts", "package.json", "tsconfig.json"]) fs.symlinkSync(path.join(REPO_ROOT, entry), path.join(src, entry));
  for (const pkg of fs.readdirSync(path.join(REPO_ROOT, "packages"))) {
    if (pkg !== "cli") fs.symlinkSync(path.join(REPO_ROOT, "packages", pkg), path.join(src, "packages", pkg));
  }
  const current = devPartsManifest().version;
  const patch = (file: string, from: string, to: string) => {
    const text = fs.readFileSync(file, "utf8");
    if (!text.includes(from)) throw new Error(`${file} does not hold ${from}`);
    fs.writeFileSync(file, text.replace(from, to));
  };
  patch(path.join(cli, "src/embedded-assets.generated.ts"), `export const RUNFREE_VERSION = "${current}" as const;`, `export const RUNFREE_VERSION = "${version}" as const;`);
  patch(path.join(cli, "src/vm/parts-manifest.generated.ts"), `"version": "${current}",`, `"version": "${version}",`);
  const out = path.join(work, "runfree-other");
  const built = childProcess.spawnSync(path.join(REPO_ROOT, "bunw"), ["build", path.join(cli, "src/cli.ts"), "--compile", "--outfile", out], { cwd: work, encoding: "utf8" });
  if (built.status !== 0) throw new Error(`the other build did not compile: ${built.stderr}`);
  // As scripts/build-bin.ts: macOS kills an unsigned arm64 binary.
  if (process.platform === "darwin") childProcess.execFileSync(path.join(REPO_ROOT, "scripts/macos-code-signing.sh"), ["sign-local", out], { stdio: "ignore" });
  fs.rmSync(src, { recursive: true, force: true });
  return out;
}

function git(cwd: string, args: readonly string[]): void {
  childProcess.execFileSync("git", ["-c", "user.name=Runfree VM Test", "-c", "user.email=vm-test@runfree.invalid", ...args], { cwd, stdio: "ignore" });
}

/** What only one host needs in the CLI's environment: on macOS the VM launcher's developer gate (host-support.ts). */
const HOST_ENV: NodeJS.ProcessEnv = process.platform === "darwin" ? { RUNFREE_VZ_SPIKE: "1" } : {};
/** The build targets that make `dist/runfree` and its parts on this host, for the refusals below. */
const SUITE_TARGET = process.platform === "darwin" ? "make test-runtime-vm-mac" : "make test-runtime-vm";

/**
 * The command that runs `argv` under a pseudo-terminal and passes its exit
 * code on. Linux: util-linux `script`, which takes one shell command. macOS:
 * BSD `script` refuses an stdin that is not a terminal (the tests' is a
 * pipe), so pty-run.py does the same job with the system Python.
 */
function ptyCommand(argv: readonly string[]): readonly [string, string[]] {
  if (process.platform === "darwin") return ["/usr/bin/python3", ["-I", path.join(REPO_ROOT, "tests/runtime/vm/pty-run.py"), ...argv]];
  return ["script", ["-qfec", argv.map((a) => `'${a.replace(/'/g, "'\\''")}'`).join(" "), "/dev/null"]];
}

const APPROVE_LINE = /^runfree control approve ([a-z-]+) --subject-digest (sha256:[0-9a-f]{64})$/;

/** An interactive session under a pseudo-terminal (`ptyCommand`), and the `runfree` process inside it. */
export type PtySession = Readonly<{
  child: ChildProcess;
  /** The `runfree` process (signal target). */
  pid: number;
  /** The stand-in's conversation id (its probe folder), once held. */
  conversation: string;
  output(): string;
  /** The CLI's exit code (the pseudo-terminal command passes it on). */
  exited: Promise<number>;
  write(text: string): void;
}>;

export class CliProject {
  readonly root: string;
  readonly projectRoot: string;
  readonly prompts: string;
  readonly env: NodeJS.ProcessEnv;
  readonly bin: string;
  readonly hash: string;
  readonly paths: ProjectdPaths;
  readonly #sessions = new Set<ChildProcess>();

  private constructor(root: string, bin: string, backend: "vm" | "docker") {
    this.root = root;
    this.bin = bin;
    this.projectRoot = path.join(root, "p");
    this.prompts = path.join(root, "prompts");
    const home = path.join(root, "home");
    for (const dir of [this.projectRoot, this.prompts, home]) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    this.env = {
      PATH: `${process.env.PATH ?? "/usr/bin:/bin"}:/usr/sbin:/sbin`,
      HOME: home,
      LANG: "C.UTF-8",
      TERM: "xterm",
      SHELL: "/bin/sh",
      // The maintainer's Docker client config (as the Docker live fixture); nothing else of the real HOME.
      DOCKER_CONFIG: process.env.DOCKER_CONFIG ?? path.join(os.homedir(), ".docker"),
      ...(process.env.DOCKER_HOST === undefined ? {} : { DOCKER_HOST: process.env.DOCKER_HOST }),
      XDG_CONFIG_HOME: path.join(root, "x/config"),
      XDG_DATA_HOME: path.join(root, "x/data"),
      XDG_STATE_HOME: path.join(root, "x/state"),
      XDG_CACHE_HOME: path.join(root, "x/cache"),
      RUNFREE_BACKEND: backend,
      ...HOST_ENV,
    };
    this.hash = projectHash(this.projectRoot);
    this.paths = projectdPaths(this.hash, this.env);
  }

  /**
   * A fresh project with the stand-in image and the agent-claude service,
   * its startup controls and build input approved through the CLI's own
   * refusals. No daemon, no CA and no converted disk exist yet.
   *
   * The measurement benches (plan WP7.3) use the other shape: `standIn:
   * false` keeps the image's real agents, `services` names the services to
   * enable instead of `agent-claude`, and `backend: "docker"` runs the same
   * commands on today's Docker backend (spec O3).
   */
  static create(o: Readonly<{ binary?: string; backend?: "vm" | "docker"; standIn?: boolean; services?: readonly string[] }> = {}): CliProject {
    const root = fs.realpathSync(fs.mkdtempSync(path.join(fixtureTmpRoot(), VM_FIXTURE_PREFIX)));
    const project = new CliProject(root, installCli(path.join(root, "prefix"), o.binary ?? builtCli()), o.backend ?? "vm");
    try {
      project.#provision(o.standIn !== false, o.services ?? ["agent-claude"]);
    } catch (error) {
      project.dispose();
      throw error;
    }
    return project;
  }

  #provision(standIn: boolean, services: readonly string[]): void {
    fs.writeFileSync(path.join(this.projectRoot, "package.json"), `${JSON.stringify({ name: "runfree-vm-cli-live", private: true })}\n`);
    fs.writeFileSync(path.join(this.projectRoot, ".gitignore"), `${STAND_IN_DIR}/\n`);
    git(this.projectRoot, ["init", "-q", "-b", "main"]);
    git(this.projectRoot, ["add", "package.json", ".gitignore"]);
    git(this.projectRoot, ["commit", "-q", "-m", "initial"]);
    for (const args of [["init"], ["image", "init"], ...services.map((s) => ["service", "enable", s, "--no-reload"])]) this.ok(args);
    const image = path.join(this.projectRoot, ".runfree/image");
    if (standIn) {
      fs.writeFileSync(path.join(image, STAND_IN_FILE), STAND_IN, { mode: 0o755 });
      fs.appendFileSync(path.join(image, "Dockerfile"), STAND_IN_DOCKERFILE);
    }

    // `up` runs the startup review first and refuses with the exact approval
    // commands, before any daemon starts (nothing exists in the VM folder).
    const refused = this.run(["up"]);
    const approvals = refused.output.split("\n").map((l) => APPROVE_LINE.exec(l.trim())).filter((m): m is RegExpExecArray => m !== null);
    if (refused.status === 0 || approvals.length === 0) throw new Error(`the first up did not refuse with the control approvals: ${shown(refused)}`);
    if (fs.existsSync(this.paths.socket)) throw new Error("the refused up started a project daemon");
    for (const [, subject, digest] of approvals) this.ok(["control", "approve", subject as string, "--subject-digest", digest as string]);
    this.ok(["image", "approve-context"]);
  }

  /** A prompt file outside the project. */
  prompt(name: string, script: string): string {
    const file = path.join(this.prompts, `${name}.sh`);
    fs.writeFileSync(file, script, { mode: 0o600 });
    return file;
  }

  /** `bin`: another install's binary (a CLI of another build), run on this project. */
  run(args: readonly string[], o: Readonly<{ timeoutMs?: number; input?: string; env?: NodeJS.ProcessEnv; bin?: string }> = {}): CliResult {
    const r = childProcess.spawnSync(o.bin ?? this.bin, [...args], {
      cwd: this.projectRoot,
      env: { ...this.env, ...o.env },
      encoding: "utf8",
      input: o.input ?? "",
      maxBuffer: CAPTURE_MAX_BYTES,
      timeout: o.timeoutMs ?? DEFAULT_COMMAND_TIMEOUT_MS,
      killSignal: "SIGKILL",
    });
    if (r.error) throw r.error;
    const stdout = r.stdout ?? "";
    const stderr = r.stderr ?? "";
    return { status: r.status ?? (r.signal ? 128 : 1), stdout, stderr, output: `${stdout}${stderr}` };
  }

  /** `run`, failing the test with the output unless it exits 0. */
  ok(args: readonly string[], o: Parameters<CliProject["run"]>[1] = {}): CliResult {
    const r = this.run(args, o);
    if (r.status !== 0) throw new Error(`runfree ${args.join(" ")} failed: ${shown(r)}`);
    return r;
  }

  /** A long-running command (`logs proxy`, `credential sync --watch`), its output collected. */
  spawn(args: readonly string[], env: NodeJS.ProcessEnv = {}): { child: ChildProcess; output(): string; exited: Promise<number | null> } {
    const child = childProcess.spawn(this.bin, [...args], { cwd: this.projectRoot, env: { ...this.env, ...env }, stdio: ["pipe", "pipe", "pipe"] });
    this.#sessions.add(child);
    let out = "";
    child.stdout?.on("data", (d: Buffer) => (out += d.toString("utf8")));
    child.stderr?.on("data", (d: Buffer) => (out += d.toString("utf8")));
    const exited = new Promise<number | null>((resolve) => child.once("exit", (code, signal) => resolve(code ?? (signal ? 128 : null))));
    void exited.then(() => this.#sessions.delete(child));
    return { child, output: () => out, exited };
  }

  get workspace(): string {
    return path.join(this.projectRoot, STAND_IN_DIR);
  }

  get stateDir(): string {
    return this.paths.stateDir;
  }

  get caFiles(): Readonly<{ cert: string; key: string }> {
    return projectCaPaths(this.paths.stateDir);
  }

  /** The stand-in's conversation ids that hold a session, in order. */
  heldConversations(): string[] {
    try {
      return fs.readFileSync(path.join(this.workspace, "held"), "utf8").split("\n").filter((l) => l !== "");
    } catch {
      return [];
    }
  }

  /**
   * `runfree <args>` with a terminal. `hold`: the stand-in stays up (and the
   * call waits until it says so); otherwise the caller waits for `exited`.
   */
  async pty(args: readonly string[], o: Readonly<{ hold?: boolean; startMs?: number }> = {}): Promise<PtySession> {
    fs.mkdirSync(this.workspace, { recursive: true });
    const hold = path.join(this.workspace, "hold");
    if (o.hold === true) fs.writeFileSync(hold, "");
    else fs.rmSync(hold, { force: true });
    const before = this.heldConversations().length;
    const child = childProcess.spawn(...ptyCommand([this.bin, ...args]), { cwd: this.projectRoot, env: this.env, stdio: ["pipe", "pipe", "pipe"] });
    this.#sessions.add(child);
    let out = "";
    child.stdout?.on("data", (d: Buffer) => (out += d.toString("utf8")));
    child.stderr?.on("data", (d: Buffer) => (out += d.toString("utf8")));
    const exited = new Promise<number>((resolve) => child.once("exit", (code, signal) => resolve(code ?? (signal ? 128 : -1))));
    void exited.then(() => this.#sessions.delete(child));
    let done = false;
    void exited.then(() => (done = true));
    const pid = await waitFor(`the runfree process of \`runfree ${args.join(" ")}\``, () => (done ? -1 : this.#descendantRunfree(child.pid ?? -1)), 30_000);
    if (pid === -1) throw new Error(`\`runfree ${args.join(" ")}\` ended at once: ${shown(out)}`);
    let conversation = "";
    if (o.hold === true) {
      const end = Date.now() + (o.startMs ?? 5 * 60_000);
      while (this.heldConversations().length <= before) {
        if (done) throw new Error(`\`runfree ${args.join(" ")}\` ended before its session held: ${shown(out)}`);
        if (Date.now() > end) throw new Error(`\`runfree ${args.join(" ")}\` did not hold a session: ${shown(out)}`);
        await new Promise((r) => setTimeout(r, 200));
      }
      conversation = this.heldConversations()[before] as string;
    }
    return { child, pid, conversation, output: () => out, exited, write: (text: string) => child.stdin?.write(text) };
  }

  #descendantRunfree(root: number): number | undefined {
    const queue = [root];
    while (queue.length > 0) {
      const pid = queue.shift() as number;
      if (cmdline(pid)?.[0] === this.bin) return pid;
      queue.push(...childPids(pid));
    }
    return undefined;
  }

  /** Runs `script` in the held session's guest (as the agent) and returns its output; the last line is `exit=<status>`. */
  async probe(session: PtySession, name: string, script: string, timeoutMs = 120_000): Promise<string> {
    const dir = path.join(this.workspace, "s", session.conversation);
    const out = path.join(dir, "out", name);
    fs.rmSync(out, { force: true });
    fs.writeFileSync(path.join(dir, "cmd", `.${name}`), script);
    fs.renameSync(path.join(dir, "cmd", `.${name}`), path.join(dir, "cmd", `${name}.sh`));
    await waitFor(`probe ${name} in session ${session.conversation}`, () => fs.existsSync(out), timeoutMs);
    return fs.readFileSync(out, "utf8");
  }

  /** Ends a pty session with `signal` and returns its exit code. */
  async end(session: PtySession, signal: NodeJS.Signals = "SIGTERM"): Promise<number> {
    if (processAlive(session.pid)) process.kill(session.pid, signal);
    return session.exited;
  }

  /** `runfree status` output (always exits 0 when the CLI can read state). */
  status(): string {
    return this.ok(["status"]).output;
  }

  /** The running daemon's pid from `runfree status`, or undefined. */
  daemonPid(): number | undefined {
    const m = /project daemon: running \(pid (\d+)/.exec(this.status());
    return m ? Number(m[1]) : undefined;
  }

  /** The proxy VM's boot id from `runfree status`, or undefined. */
  proxyBoot(): string | undefined {
    return /proxy VM: ready \(boot ([0-9a-f-]{36})/.exec(this.status())?.[1];
  }

  /** Ends whatever is left: sessions, the daemon and its VMs (destroy --force), the project image this run built, the root. */
  dispose(): void {
    for (const child of this.#sessions) child.kill("SIGKILL");
    if (fs.existsSync(this.bin)) {
      try {
        this.run(["destroy", "--force"], { timeoutMs: 5 * 60_000 });
      } catch {
        // The leak check below reports what is left.
      }
    }
    for (const pid of processesMentioning(this.root)) {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        // Gone already.
      }
    }
    // Only this project's own image tags (its hash is this run's alone).
    const tags = childProcess.spawnSync("docker", ["image", "ls", "--format", "{{.Repository}}:{{.Tag}}", "runfree/agent-project"], { encoding: "utf8" });
    const mine = (tags.stdout ?? "").split("\n").filter((t) => t.startsWith(`runfree/agent-project:${this.hash}-`));
    if (mine.length > 0) childProcess.spawnSync("docker", ["image", "rm", ...mine], { stdio: "ignore" });
    fs.rmSync(this.root, { recursive: true, force: true });
  }
}
