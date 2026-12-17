// The real CLI, both backends: start time, agent VM memory with the real
// Claude Code and Codex binaries, today's Docker memory for the same
// commands, and the daemon's idle exit (VM runtime spec VM-AG-10, VM-PD-5,
// O2, O3; plan WP7.3). Every step is a `runfree` command run by the built
// binary (cli-live.ts), on a fresh project whose image keeps the real agents
// (no stand-in).
//
// Credentials and network: none and nothing real. A user-defined service
// (`user-rfbench-stub`, test-only) projects made-up placeholder tokens
// (ANTHROPIC_AUTH_TOKEN, CODEX_API_KEY) and points ANTHROPIC_BASE_URL /
// OPENAI_BASE_URL at `stub.rfvm.invalid`, an allowed name that resolves
// nowhere (RFC 6761 `.invalid`): the agents start, their first request
// leaves the agent as a normal CONNECT, and the proxy answers its upstream
// failure. The agents' operational services (`agent-claude`, `agent-codex`,
// hosts only) must be enabled for the commands to run; their hosts are
// allowed but never addressed. This approximates real use: the agent binaries load,
// render their TUI, and run one failed turn; no model answers.
//
// Memory on the VM backend is QEMU's RssShmem (the guest RAM resident in its
// shared memfd; the guest reports freed pages back) plus the RSS of every
// host process of the project. On the Docker backend it is `docker stats`
// of the project's containers plus the same host processes. The in-guest
// view (`/proc/meminfo`, the agent's own RSS) comes from Claude Code's `!`
// bash mode when its output can be read from the terminal.

import childProcess from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { afterAll, describe, test } from "vitest";

import { QEMU_BINARY } from "../../../../packages/cli/src/vm/confine.ts";
import { confinedHelperPid } from "../../../../packages/cli/src/vm/helper-pid.ts";
import { CliProject, type PtySession } from "../cli-live.ts";
import { cmdline, leftoverFixtureState, processesMentioning, waitFor } from "../fixture.ts";
import { BENCH_DEADLINE_MS, pct, r1, record, rssMiB, rssShmemMiB, since, sleep } from "./support.ts";

const BENCH = "cli";
const STUB_HOST = "stub.rfvm.invalid";
const SERVICE_ID = "user-rfbench-stub";
/** Made-up placeholders, never real credentials. */
const PLACEHOLDER = `rfbench-placeholder-${crypto.randomBytes(6).toString("hex")}`;
const SETTLE_MS = 25_000;
const SAMPLE_MS = 15_000;
const READY_MARK = "RF-READY-MARK";

const projects: CliProject[] = [];

afterAll(() => {
  for (const p of projects) p.dispose();
  if (leftoverFixtureState().length > 0) throw new Error(`leftover fixture state: ${leftoverFixtureState().join(", ")}`);
}, BENCH_DEADLINE_MS);

/** The stub service: allowed name nowhere, placeholder keys, base URLs at the stub. */
function stubService(project: CliProject): void {
  const definition = {
    schemaVersion: 1,
    id: SERVICE_ID,
    label: "Bench stub provider (test-only)",
    revision: 1,
    hosts: [{ host: STUB_HOST }],
    explanations: ["Measurement bench: points the agents' provider base URLs at a name that resolves nowhere; placeholder keys only."],
    parameters: [
      { key: "anthropic-base-url", envVar: "ANTHROPIC_BASE_URL", description: "Claude Code API base URL" },
      { key: "anthropic-auth-token", envVar: "ANTHROPIC_AUTH_TOKEN", description: "placeholder bearer token (Claude Code skips its login screen)" },
      { key: "openai-base-url", envVar: "OPENAI_BASE_URL", description: "Codex API base URL" },
      { key: "codex-api-key", envVar: "CODEX_API_KEY", description: "placeholder key" },
    ],
    neverAutoSuggest: true,
  };
  const file = path.join(project.root, `${SERVICE_ID}.runfree-service.json`);
  fs.writeFileSync(file, `${JSON.stringify(definition, null, 2)}\n`);
  project.ok(["service", "custom", "add", SERVICE_ID, "--from-file", file, "--yes"]);
  // ANTHROPIC_API_KEY and OPENAI_API_KEY belong to the curated provider
  // services, which conflict with the agents' operational services on the same
  // hosts; the agents' alternative token names are plain parameters here.
  project.ok([
    "service",
    "enable",
    SERVICE_ID,
    "--param",
    `anthropic-base-url=https://${STUB_HOST}`,
    "--param",
    `anthropic-auth-token=${PLACEHOLDER}`,
    "--param",
    `openai-base-url=https://${STUB_HOST}/v1`,
    "--param",
    `codex-api-key=${PLACEHOLDER}`,
    "--no-reload",
  ]);
}

function newProject(backend: "vm" | "docker"): CliProject {
  // `runfree claude` and `runfree codex` refuse without their operational
  // services (hosts only, no credential); their hosts are allowed but never
  // addressed, since both base URLs point at the stub.
  const project = CliProject.create({ backend, standIn: false, services: ["agent-claude", "agent-codex"] });
  projects.push(project);
  stubService(project);
  return project;
}

/** Wall time of one `runfree` command. */
function timed(project: CliProject, args: readonly string[]): number {
  const t0 = performance.now();
  project.ok(args, { timeoutMs: 20 * 60_000 });
  return since(t0);
}

/** `runfree shell` under a pty: ms until a command typed at once prints its mark, then `exit`. */
async function shellStartMs(project: CliProject): Promise<number> {
  const t0 = performance.now();
  const shell = await project.pty(["shell"]);
  shell.write(`echo ${READY_MARK}-$$\n`);
  await waitFor("the shell to answer", () => new RegExp(`${READY_MARK}-\\d+`).test(shell.output()), 15 * 60_000);
  const ms = since(t0);
  shell.write("exit\n");
  await shell.exited;
  return ms;
}

/** QEMU pids of this project (the real ones under their rfconfine waiters). */
function qemuPids(project: CliProject): number[] {
  const out: number[] = [];
  for (const waiter of processesMentioning(project.root)) {
    if (cmdline(waiter)?.[1] !== "run") continue;
    const pid = confinedHelperPid(waiter, QEMU_BINARY);
    if (pid !== undefined) out.push(pid);
  }
  return out;
}

/** Every host process of the project (daemon, helpers, CLIs) with its RSS. */
function hostProcesses(project: CliProject): { totalMiB: number; byName: Record<string, number> } {
  const byName: Record<string, number> = {};
  let total = 0;
  for (const pid of processesMentioning(project.root)) {
    const argv = cmdline(pid) ?? [];
    const name = argv[0]?.endsWith("runfree") ? `runfree ${argv.slice(1, 3).join(" ")}` : path.basename(argv[0] ?? "?");
    const rss = rssMiB(pid);
    total += rss;
    byName[name] = r1((byName[name] ?? 0) + rss);
  }
  return { totalMiB: r1(total), byName };
}

/** The in-guest numbers Claude Code's `!` bash mode printed, if they can be read from the terminal. */
function guestView(output: string): Record<string, string> {
  const flat = output.replace(/\u001b\[[0-9;?]*[a-zA-Z]/g, "");
  const pick = (re: RegExp): string | undefined => re.exec(flat)?.[1]?.trim();
  return {
    ...(pick(/MemTotal:\s+(\d+ kB)/) ? { memTotal: pick(/MemTotal:\s+(\d+ kB)/) as string } : {}),
    ...(pick(/MemAvailable:\s+(\d+ kB)/) ? { memAvailable: pick(/MemAvailable:\s+(\d+ kB)/) as string } : {}),
    ...(pick(/RF-PS\n([\s\S]{0,400}?)RF-PS-END/) ? { topRss: pick(/RF-PS\n([\s\S]{0,400}?)RF-PS-END/) as string } : {}),
  };
}

const GUEST_VIEW_COMMAND = "echo RF-PS; grep -E 'MemTotal|MemAvailable' /proc/meminfo; ps -eo rss,comm --sort=-rss | head -4; echo RF-PS-END";

type VmSample = { guestRamMiB: number; qemuRssMiB: number; hostTotalMiB: number; hostByName: Record<string, number> };

/** Samples the session VM's guest RAM for `ms` (peak and last), with the host process total. */
async function sampleVm(project: CliProject, sessionQemu: number, ms: number): Promise<VmSample & { guestRamPeakMiB: number }> {
  let peak = 0;
  const end = Date.now() + ms;
  while (Date.now() < end) {
    peak = Math.max(peak, rssShmemMiB(sessionQemu));
    await sleep(500);
  }
  const host = hostProcesses(project);
  return { guestRamMiB: r1(rssShmemMiB(sessionQemu)), guestRamPeakMiB: r1(peak), qemuRssMiB: r1(rssMiB(sessionQemu)), hostTotalMiB: host.totalMiB, hostByName: host.byName };
}

/** Waits for the session's own QEMU (not the proxy VM's) to appear. */
async function sessionQemu(project: CliProject, before: readonly number[], exitedEarly: () => boolean = () => false): Promise<number> {
  return waitFor(
    "the session VM's QEMU",
    () => {
      exitedEarly();
      return qemuPids(project).find((p) => !before.includes(p));
    },
    15 * 60_000,
  );
}

/** `docker stats` of the project's containers: name → MiB. */
function dockerStats(project: CliProject): Record<string, number> {
  const r = childProcess.spawnSync("docker", ["stats", "--no-stream", "--format", "{{.Name}}\t{{.MemUsage}}"], { encoding: "utf8" });
  const out: Record<string, number> = {};
  for (const line of (r.stdout ?? "").split("\n")) {
    const [name, usage] = line.split("\t");
    if (!name?.startsWith(`runfree-${project.hash}`)) continue;
    const m = /^([\d.]+)\s*(KiB|MiB|GiB|B)/.exec(usage ?? "");
    if (!m) continue;
    const n = Number(m[1]);
    out[name.replace(`runfree-${project.hash}-`, "")] = r1(m[2] === "GiB" ? n * 1024 : m[2] === "KiB" ? n / 1024 : m[2] === "B" ? n / 1024 / 1024 : n);
  }
  return out;
}

async function waitForSessionContainer(project: CliProject, exitedEarly: () => boolean): Promise<string> {
  return waitFor("the session container", () => {
    exitedEarly();
    const r = childProcess.spawnSync("docker", ["ps", "--format", "{{.Names}}", "--filter", `name=runfree-${project.hash}-session`], { encoding: "utf8" });
    const name = (r.stdout ?? "").split("\n").find((l) => l !== "");
    return name;
  }, 15 * 60_000);
}

/** Runs one agent under a pty: idle at its first screen, after one prompt, with the guest view; `measure` reads the backend's memory. */
async function agentRun(project: CliProject, agent: "claude" | "codex", measure: (phase: string) => Promise<Record<string, unknown>>, onStarted: (exitedEarly: () => boolean) => Promise<void>): Promise<PtySession> {
  const session = await project.pty([agent]);
  let exited = false;
  void session.exited.then(() => (exited = true));
  const exitedEarly = (): boolean => {
    if (exited) throw new Error(`\`runfree ${agent}\` ended before its session started: ${session.output().replace(/\u001b\[[0-9;?]*[a-zA-Z]/g, "").slice(-1500)}`);
    return false;
  };
  await onStarted(exitedEarly);
  await sleep(SETTLE_MS);
  const idle = await measure("idle at the first screen");
  // Claude Code's first screen on a fresh project is its security note ("Press Enter to continue").
  if (agent === "claude" && /Press Enter to continue/.test(session.output())) {
    session.write("\r");
    await sleep(5_000);
  }
  // One turn: the request leaves as a CONNECT to the stub host and fails there.
  session.write("Say hello in one word.\r");
  await sleep(SETTLE_MS);
  const afterPrompt = await measure("after one prompt (failed upstream)");
  let guest: Record<string, string> = {};
  if (agent === "claude") {
    session.write("!");
    await sleep(500);
    session.write(`${GUEST_VIEW_COMMAND}\r`);
    await sleep(8_000);
    guest = guestView(session.output());
  }
  record({
    bench: BENCH,
    item: `${project.env.RUNFREE_BACKEND} backend: runfree ${agent} memory`,
    value: { idle, afterPrompt, guestView: guest, screenTail: session.output().replace(/\u001b\[[0-9;?]*[a-zA-Z]/g, "").slice(-400) },
    method: `\`runfree ${agent}\` under a pty on a fresh project with the real agent image; ${SETTLE_MS / 1000} s after start, then one prompt (the request fails at ${STUB_HOST}), ${SETTLE_MS / 1000} s later again; Claude Code's \`!\` bash mode for the in-guest view`,
  });
  return session;
}

describe("VM backend: start time, agent VM memory with the real agents, idle exit", () => {
  test(
    "up (first, then warm), shell start (first: image build and convert, then warm), claude and codex memory, scripted tool workload",
    async () => {
      const project = newProject("vm");
      const upFirstMs = timed(project, ["up"]);
      project.ok(["stop"]);
      await waitFor("the daemon to be gone", () => project.daemonPid() === undefined, 60_000);
      const upWarmMs = timed(project, ["up"]);
      const proxyQemu = qemuPids(project);
      const shellFirstMs = await shellStartMs(project);
      const shellWarm: number[] = [];
      for (let i = 0; i < 3; i += 1) shellWarm.push(await shellStartMs(project));
      record({
        bench: BENCH,
        item: "vm backend: start time",
        value: { upFirstMs, upWarmMs, shellFirstMs, shellWarmMs: shellWarm, shellWarmMedianMs: pct(shellWarm, 0.5), idleHost: hostProcesses(project) },
        method: "wall time of `runfree up` on a fresh project (daemon start, proxy VM boot to ready, CA) and again after `runfree stop`; `runfree shell` under a pty until a command typed at once answers (first: project image build and disk conversion; then three warm starts: agent VM boot, session entry, zsh)",
      });

      for (const agent of ["claude", "codex"] as const) {
        let qemu = 0;
        const session = await agentRun(
          project,
          agent,
          async (phase) => {
            const s = await sampleVm(project, qemu, SAMPLE_MS);
            return { phase, ...s };
          },
          async (exitedEarly) => {
            qemu = await sessionQemu(project, proxyQemu, exitedEarly);
          },
        );
        await project.end(session);
        await waitFor("the session VM to be gone", () => !qemuPids(project).includes(qemu), 60_000);
      }

      const events = fs.existsSync(path.join(project.paths.vmDir, "proxy-events.log")) ? fs.readFileSync(path.join(project.paths.vmDir, "proxy-events.log"), "utf8") : "";
      record({
        bench: BENCH,
        item: "vm backend: hosts the agents addressed",
        value: {
          stubLines: events.split("\n").filter((l) => l.includes(STUB_HOST)).length,
          providerLines: events.split("\n").filter((l) => /anthropic\.com|claude\.com|openai\.com|chatgpt\.com/.test(l)).map((l) => l.slice(0, 300)),
        },
        method: "proxy event log lines naming the stub host versus the providers' real hosts after both agent runs (the operational services allow those hosts; the placeholder tokens are bound to no host)",
      });

      // A scripted tool workload in a shell session: a 200 MiB node heap, then 500 MB of files read (page cache).
      const shell = await project.pty(["shell"]);
      const qemu = await sessionQemu(project, proxyQemu);
      shell.write(`echo ${READY_MARK}-$$\n`);
      await waitFor("the shell", () => shell.output().includes(READY_MARK), 15 * 60_000);
      const idle = await sampleVm(project, qemu, 5_000);
      shell.write("node -e 'const a=[];for(let i=0;i<200;i++)a.push(Buffer.alloc(1048576,1));setTimeout(()=>{},15000)' & find / -xdev -type f -size +64k 2>/dev/null | head -2000 | xargs -r cat 2>/dev/null | head -c 524288000 | wc -c; wait; echo RF-WORK-DONE\n");
      const busy = await sampleVm(project, qemu, 20_000);
      await waitFor("the workload to end", () => shell.output().includes("RF-WORK-DONE"), 120_000);
      const after = await sampleVm(project, qemu, 3_000);
      record({
        bench: BENCH,
        item: "vm backend: shell session memory, scripted tool workload",
        value: { idle, busy, after },
        method: "`runfree shell` under a pty; guest RAM (QEMU RssShmem) idle, during a node process holding 200 MiB plus 500 MB of file reads, and 3 s after",
      });
      shell.write("exit\n");
      await shell.exited;
      await waitFor("the shell VM to be gone", () => !qemuPids(project).includes(qemu), 60_000);

      if (process.env.BENCH_IDLE_EXIT === "1") {
        // VM-PD-5: no client, no session; the daemon and its proxy VM should go after 10 minutes.
        const t0 = Date.now();
        const pid = project.daemonPid();
        await sleep(60_000);
        const idleHost = hostProcesses(project);
        let exitedAfterS: number | undefined;
        while (Date.now() - t0 < 15 * 60_000) {
          if (pid === undefined || !fs.existsSync(`/proc/${pid}`)) {
            exitedAfterS = Math.round((Date.now() - t0) / 1000);
            break;
          }
          await sleep(5_000);
        }
        record({
          bench: BENCH,
          item: "vm backend: idle exit",
          value: { daemonPid: pid, exitedAfterS: exitedAfterS ?? null, idleFootprintAt1min: idleHost, processesLeft: processesMentioning(project.root).length },
          method: "after the last session ended: the daemon pid from `runfree status`; host processes 1 minute in; seconds until the daemon process is gone (polled every 5 s, 15 min bound)",
        });
      }
    },
    BENCH_DEADLINE_MS,
  );
});

describe("Docker backend: today's memory for the same commands (O3)", () => {
  test(
    "up, shell start, claude and codex memory",
    async () => {
      const project = newProject("docker");
      const upFirstMs = timed(project, ["up"]);
      const shellFirstMs = await shellStartMs(project);
      const shellWarm: number[] = [];
      for (let i = 0; i < 3; i += 1) shellWarm.push(await shellStartMs(project));
      record({
        bench: BENCH,
        item: "docker backend: start time",
        value: { upFirstMs, shellFirstMs, shellWarmMs: shellWarm, shellWarmMedianMs: pct(shellWarm, 0.5), idleContainers: dockerStats(project), idleHost: hostProcesses(project) },
        method: "wall time of `runfree up` on a fresh project (image build, compose up, proxy ready) and of `runfree shell` under a pty until a command typed at once answers, three warm starts",
      });
      for (const agent of ["claude", "codex"] as const) {
        const session = await agentRun(
          project,
          agent,
          async (phase) => ({ phase, containers: dockerStats(project), host: hostProcesses(project) }),
          async (exitedEarly) => {
            await waitForSessionContainer(project, exitedEarly);
          },
        );
        await project.end(session);
        await sleep(3_000);
      }
    },
    BENCH_DEADLINE_MS,
  );
});
