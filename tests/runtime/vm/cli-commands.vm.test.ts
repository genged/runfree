// Every spec §14 command on the VM backend, end to end through the real
// built CLI (`RUNFREE_BACKEND=vm`; VM runtime plan WP6.6; spec §14, D36,
// D37, VM-PD-4a, VM-AG-11): the backend-neutral cases of today's Docker core
// tier, on one fresh project shared by the whole file (one conversion, one
// daemon), in the order a user meets them.
//
//   up / status / resources / doctor   the CLI makes the CA, the daemon boots the proxy VM
//   host add, run (headless)           live policy; exit 0, 68, --accept-denied-writes
//   credential add / sync / remove, runtime reload-policy [--force]
//   up --audit-network, audit status / report / off
//   runfree, claude, shell, sessions, stop (refused), forward, vnc, logs proxy --verbose
//   signals                            129 / 130 / 143 from the session CLI (VM-AG-11)
//   resume                             an interrupted conversation, by its recovery id
//   runtime recover, rebuild, stop --force, destroy

import crypto, { X509Certificate } from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { OAUTH_DISK_FILE } from "../../../packages/cli/src/vm/projectd/oauth-disk.ts";
import { imagesDir } from "../../../packages/cli/src/vm/image-convert.ts";
import { CliProject, type PtySession, shown } from "./cli-live.ts";
import { leftoverFixtureState, processAlive, processesMentioning, waitFor } from "./fixture.ts";

// The projectd ops (VM-PD-3) each command here reaches, so the whole API
// runs through the CLI (VM-T-2); pending, decide and clearDeny are in
// cli-approvals.vm.test.ts, a daemon of another build in cli-upgrade.vm.test.ts.
//
//   hello          every command          addSession     runfree, claude, shell, run, resume
//   removeSession  a session's end        status         status, resources, sessions
//   setPolicy      host add, up, reload   setToken       credential sync, remove
//   audit          up --audit-network, audit off
//   verbose        logs proxy --verbose   logs           logs proxy, audit report, run's denial count
//   restart        reload-policy --force  stop           stop, rebuild, destroy
//   openStream     sessions (inspector), forward and vnc connections
//   forward / unforward / listForwards    forward and vnc start / stop / status

const ALLOWED = "allowed.rfvm.invalid";
const BLOCKED = "blocked.rfvm.invalid";
const UNLISTED = "unlisted.rfvm.invalid";
const TOKEN_HOST = "tok.rfvm.invalid";
/** A made-up placeholder, never a real credential. */
const PLACEHOLDER = `rfvm-placeholder-${crypto.randomBytes(6).toString("hex")}`;

let project: CliProject;

afterAll(() => {
  project?.dispose();
  expect(leftoverFixtureState()).toEqual([]);
}, 10 * 60_000);

beforeAll(() => {
  project = CliProject.create();
  // The token source is the host environment; the session CLIs' refresh watchers read it too.
  project.env.RFVM_PLACEHOLDER = PLACEHOLDER;
}, 10 * 60_000);

/** curl as the agent, through its proxy env and the image's CA bundle: `<label>=<http code> rc=<curl exit>`. */
function curlLine(label: string, url: string, extra = ""): string {
  return `curl -sS -o /dev/null -w '${label}=%{http_code}' ${extra} ${url}; echo " rc=$?"`;
}

function lineOf(text: string, label: string): string {
  return new RegExp(`^${label}=.*$`, "m").exec(text)?.[0] ?? `(no ${label} line in: ${text})`;
}

async function freePort(): Promise<number> {
  const server = net.createServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as net.AddressInfo).port;
  await new Promise<void>((resolve) => server.close(() => resolve()));
  return port;
}

/** What a host client gets from 127.0.0.1:port: the first bytes, or the connect error code. */
async function hostRead(port: number, send = ""): Promise<string> {
  return new Promise((resolve) => {
    const socket = net.connect({ host: "127.0.0.1", port });
    let got = "";
    const timer = setTimeout(() => {
      socket.destroy();
      resolve(got === "" ? "TIMEOUT" : got);
    }, 10_000);
    socket.on("connect", () => send !== "" && socket.write(send));
    socket.on("data", (d: Buffer) => (got += d.toString("utf8")));
    socket.on("error", (e: NodeJS.ErrnoException) => {
      clearTimeout(timer);
      resolve(e.code ?? "ERROR");
    });
    socket.on("close", () => {
      clearTimeout(timer);
      resolve(got);
    });
  });
}

/** The live session ids `runfree status` lists. */
function liveSessionIds(): string[] {
  return [...project.status().matchAll(/\((?:claude|codex|pi|shell)[^,]*, (rf-\d{8}-[a-z0-9]+)\)/g)].map((m) => m[1] as string);
}

describe("lifecycle and policy, no session live", () => {
  test("up on a fresh project: the CLI creates the proxy CA on the host before the first boot (D37); status, resources and doctor see the daemon and its proxy VM; a second up keeps both", () => {
    const ca = project.caFiles;
    expect([fs.existsSync(ca.cert), fs.existsSync(ca.key)]).toEqual([false, false]);

    const up = project.ok(["up"]);
    expect(up.output).toMatch(/runtime ready/);

    const certStat = fs.lstatSync(ca.cert);
    const keyStat = fs.lstatSync(ca.key);
    expect([certStat.isFile(), certStat.nlink, certStat.mode & 0o777, certStat.uid]).toEqual([true, 1, 0o644, process.getuid?.()]);
    expect([keyStat.isFile(), keyStat.nlink, keyStat.mode & 0o777, keyStat.uid]).toEqual([true, 1, 0o600, process.getuid?.()]);
    const cert = new X509Certificate(fs.readFileSync(ca.cert));
    expect(cert.ca).toBe(true);
    expect(cert.checkPrivateKey(crypto.createPrivateKey(fs.readFileSync(ca.key)))).toBe(true);

    const pid = project.daemonPid();
    const boot = project.proxyBoot();
    expect(pid).toBeDefined();
    expect(boot, project.status()).toBeDefined();
    expect(processAlive(pid as number)).toBe(true);
    expect(project.ok(["resources"]).output).toMatch(/VM processes: [1-9]\d*, [\d.]+ MiB resident/);
    const doctor = project.ok(["doctor"]);
    // Every host check passes, whichever this host's are (host-support.ts).
    expect(doctor.output).toMatch(/ok +host:/);
    expect(doctor.output).toMatch(/ok +parts:/);
    expect(doctor.output).not.toMatch(/FAIL/);

    project.ok(["up"]);
    expect([project.daemonPid(), project.proxyBoot()]).toEqual([pid, boot]);
    // The CA is never replaced.
    expect(new X509Certificate(fs.readFileSync(ca.cert)).fingerprint256).toBe(cert.fingerprint256);
  });

  test("host add applies live; run (headless) runs the prompt in the agent VM as the agent, trusts the host-made CA, and reaches only allowed hosts; a denied write exits 68 unless --accept-denied-writes", () => {
    const added = project.ok(["host", "add", ALLOWED]);
    expect(added.output).toMatch(/effective policy: live now/);

    const reads = project.prompt("reads", [
      "echo uid=$(id -u)",
      // Allowed: TLS verifies against the CA the guest installed, then the proxy answers its upstream failure (.invalid).
      curlLine("allowed", `https://${ALLOWED}/`),
      // Not allowed: the proxy refuses inside TLS with a leaf that is not the host's.
      curlLine("blocked", `https://${BLOCKED}/`),
      "",
    ].join("\n"));
    const ran = project.run(["run", "claude", "--prompt-file", reads]);
    expect(ran.status, shown(ran)).toBe(0);
    const out = fs.readFileSync(path.join(project.workspace, "run.out"), "utf8");
    expect(out).toMatch(/^uid=1000$/m);
    expect(lineOf(out, "allowed")).toBe("allowed=502 rc=0");
    expect(lineOf(out, "blocked")).toMatch(/^blocked=000 rc=(35|60)$/);

    const write = project.prompt("write", `${curlLine("post", `https://${ALLOWED}/`, "-X POST --data x")}\n`);
    const denied = project.run(["run", "claude", "--prompt-file", write]);
    expect(denied.status, shown(denied)).toBe(68);
    expect(lineOf(fs.readFileSync(path.join(project.workspace, "run.out"), "utf8"), "post")).toBe("post=403 rc=0");
    const accepted = project.run(["run", "claude", "--prompt-file", write, "--accept-denied-writes"]);
    expect(accepted.status, shown(accepted)).toBe(0);
  });

  test("logs proxy follows the event log (the blocked host above); audit report reads it", async () => {
    const logs = project.spawn(["logs", "proxy"]);
    await waitFor("the blocked host in `logs proxy`", () => logs.output().includes(BLOCKED), 60_000);
    logs.child.kill("SIGTERM");
    expect(await logs.exited).not.toBeNull();
    expect(project.ok(["audit", "report"]).output).not.toContain(ALLOWED);
  });

  test("credential add / sync push a placeholder to the proxy VM; reload-policy keeps the proxy, --force restarts it and syncs again; credential remove takes the value back out", () => {
    project.ok(["host", "add", TOKEN_HOST]);
    project.ok(["credential", "add", "rfprobe", "--host", TOKEN_HOST, "--from-env", "RFVM_PLACEHOLDER"]);
    const sync = project.ok(["credential", "sync"]);
    expect(sync.output).toMatch(/rfprobe: synced to proxy tmpfs/);
    expect(project.ok(["credential", "status", "rfprobe"]).output).toMatch(/last sync: ok/);

    const boot = project.proxyBoot();
    const reload = project.ok(["runtime", "reload-policy"]);
    expect(reload.output).toMatch(/effective policy: live now/);
    expect(project.proxyBoot()).toBe(boot);

    const syncedAt = () => /last sync: ok \(synced to proxy tmpfs\) at (\S+)/.exec(project.ok(["credential", "status", "rfprobe"]).output)?.[1];
    const before = syncedAt();
    expect(before).toBeDefined();
    project.ok(["runtime", "reload-policy", "--force"]);
    // The restarted proxy VM holds no token; the reload synced it again from its source.
    expect(Date.parse(syncedAt() ?? "")).toBeGreaterThan(Date.parse(before as string));
    const after = project.proxyBoot();
    expect(after).toBeDefined();
    expect(after).not.toBe(boot);

    // Remove: the destination, its source binding and the proxy-held value go (a
    // source cleared alone would leave a declared token that refuses every launch).
    const removed = project.ok(["credential", "remove", "rfprobe"]);
    expect(removed.output).toMatch(/host\/proxy credential state: removed/);
    expect(project.run(["credential", "status", "rfprobe"]).output).not.toMatch(/last sync: ok/);
    // Nothing of the placeholder reached a project file.
    expect(fs.readFileSync(path.join(project.projectRoot, ".runfree/network-policy.json"), "utf8")).not.toContain(PLACEHOLDER);
  });

  test("up --audit-network lets an unlisted host through and logs it; audit report names it; audit off enforces again", () => {
    const probe = project.prompt("unlisted", `${curlLine("unlisted", `https://${UNLISTED}/`)}\n`);
    const up = project.ok(["up", "--audit-network", "10m"]);
    expect(up.output).toMatch(/audit/i);
    expect(project.ok(["audit", "status"]).output).toMatch(/network audit: ACTIVE/);
    const audited = project.run(["run", "claude", "--prompt-file", probe]);
    expect(audited.status, shown(audited)).toBe(0);
    expect(lineOf(fs.readFileSync(path.join(project.workspace, "run.out"), "utf8"), "unlisted")).toBe("unlisted=502 rc=0");
    expect(project.ok(["audit", "report"]).output).toContain(UNLISTED);

    project.ok(["audit", "off"]);
    expect(project.ok(["audit", "status"]).output).toMatch(/network audit: inactive/);
    const enforced = project.run(["run", "claude", "--prompt-file", probe]);
    expect(enforced.status, shown(enforced)).toBe(0);
    expect(lineOf(fs.readFileSync(path.join(project.workspace, "run.out"), "utf8"), "unlisted")).toMatch(/^unlisted=000 rc=(35|60)$/);
  });
});

describe("interactive sessions", () => {
  let held: PtySession;
  let sessionId: string;

  beforeAll(async () => {
    // `runfree` with no agent: the project's default agent (claude).
    held = await project.pty([], { hold: true });
    const ids = liveSessionIds();
    expect(ids).toHaveLength(1);
    sessionId = ids[0] as string;
  }, 10 * 60_000);

  test("sessions lists the live session; stop refuses while it lives and names --force; the session and daemon keep running", async () => {
    const sessions = project.ok(["sessions"]);
    expect(sessions.output).toContain(sessionId);
    const pid = project.daemonPid();
    const stop = project.run(["stop"]);
    expect(stop.status).not.toBe(0);
    expect(stop.output).toMatch(/runfree stop --force/);
    expect(project.daemonPid()).toBe(pid);
    expect(await project.probe(held, "alive", "echo still-here")).toMatch(/^still-here\nexit=0\n$/);
  });

  test("the session's agent reaches allowed hosts through its proxy; logs proxy --verbose shows the allowed request while it follows", async () => {
    const logs = project.spawn(["logs", "proxy", "--verbose"]);
    await new Promise((r) => setTimeout(r, 3_000));
    const out = await project.probe(held, "allowed", curlLine("allowed", `https://${ALLOWED}/verbose-probe`));
    expect(lineOf(out, "allowed")).toBe("allowed=502 rc=0");
    await waitFor("the allowed request in `logs proxy --verbose`", () => logs.output().includes("/verbose-probe"), 60_000);
    logs.child.kill("SIGTERM");
    await logs.exited;
  });

  test("forward and vnc: projectd holds 127.0.0.1 listeners into the session (D36); forward stop closes only the port forward, vnc stop the vnc one", async () => {
    const [webPort, vncPort] = [await freePort(), await freePort()];
    const forward = project.ok(["forward", "3000", "--host-port", String(webPort)]);
    expect(forward.output).toContain(sessionId);
    expect(await hostRead(webPort, "GET /index.html HTTP/1.0\r\n\r\n")).toContain("guest-http-ok");
    expect(project.ok(["forward", "status"]).output).toContain(`127.0.0.1:${webPort}`);

    project.ok(["vnc", "start", "--no-start-server", "--host-port", String(vncPort)]);
    expect(await hostRead(vncPort)).toBe("RFB 003.008\n");
    expect(project.ok(["vnc", "status"]).output).toContain(`127.0.0.1:${vncPort}`);
    expect(project.status()).toMatch(new RegExp(`forward open \\(vnc\\): 127\\.0\\.0\\.1:${vncPort}`));

    project.ok(["forward", "stop"]);
    expect(await hostRead(webPort)).toBe("ECONNREFUSED");
    expect(await hostRead(vncPort)).toBe("RFB 003.008\n");
    project.ok(["vnc", "stop"]);
    expect(await hostRead(vncPort)).toBe("ECONNREFUSED");
  });

  test("shell: a second session with its own VM; its exit code is the CLI's; the workspace is shared", async () => {
    const shell = await project.pty(["shell"]);
    await waitFor("a second live session", () => liveSessionIds().length === 2, 5 * 60_000);
    shell.write("echo shell-ok > /workspace/.rf/shell-mark; exit 7\n");
    expect(await shell.exited).toBe(7);
    expect(fs.readFileSync(path.join(project.workspace, "shell-mark"), "utf8")).toBe("shell-ok\n");
    expect(liveSessionIds()).toEqual([sessionId]);
  });

  test("signals: SIGTERM, SIGINT and SIGHUP end the session CLI with 143, 130 and 129; each session's VM ends with it (VM-AG-11, VM-PD-4a)", async () => {
    expect(await project.end(held, "SIGTERM")).toBe(143);
    await waitFor("no live session", () => liveSessionIds().length === 0, 60_000);
    const claude = await project.pty(["claude"], { hold: true });
    expect(await project.end(claude, "SIGINT")).toBe(130);
    const again = await project.pty(["claude"], { hold: true });
    expect(await project.end(again, "SIGHUP")).toBe(129);
    await waitFor("no live session", () => liveSessionIds().length === 0, 60_000);
    expect(project.ok(["resources"]).output).toMatch(/agent VMs: 0 live|agent VMs: none/);
  });

  test("resume: an interrupted conversation is listed with its recovery id and resumed into a new session", async () => {
    // The last ended session's (each VM's agent has the same pid, so its registry file replaced the earlier ones).
    const conversation = project.heldConversations().at(-1) as string;
    const list = project.ok(["resume", "--list"]);
    const row = list.output.split("\n").find((l) => l.includes(conversation));
    expect(row, list.output).toBeDefined();
    const id = /\brfr-[0-9a-f]{24}\b/.exec(row as string)?.[0] as string;
    const resumed = await project.pty(["resume", id]);
    expect(await resumed.exited, resumed.output()).toBe(0);
    const argv = fs.readFileSync(path.join(project.workspace, "argv"), "utf8").trim().split("\n").at(-1);
    expect(argv).toMatch(new RegExp(`--resume ${conversation}$`));
  });
});

describe("recovery and teardown", () => {
  test("runtime recover reports state and changes nothing", () => {
    const pid = project.daemonPid();
    const boot = project.proxyBoot();
    const recover = project.ok(["runtime", "recover"]);
    expect(recover.output).toMatch(/nothing to recover/);
    expect([project.daemonPid(), project.proxyBoot()]).toEqual([pid, boot]);
  });

  test("rebuild: stops the daemon, replaces the converted disk with a fresh conversion of the forced build; the next session runs", async () => {
    const disks = () => fs.readdirSync(imagesDir(project.stateDir)).filter((n) => n.endsWith(".ext4"));
    const [disk] = disks();
    expect(disk).toBeDefined();
    const before = fs.statSync(path.join(imagesDir(project.stateDir), disk as string));
    const pid = project.daemonPid() as number;

    const rebuilt = project.run(["rebuild"]);
    expect(rebuilt.status, shown(rebuilt)).toBe(0);
    expect(processAlive(pid)).toBe(false);
    const after = disks();
    expect(after).toHaveLength(1);
    const fresh = fs.statSync(path.join(imagesDir(project.stateDir), after[0] as string));
    expect(`${fresh.ino}:${fresh.mtimeMs}`).not.toBe(`${before.ino}:${before.mtimeMs}`);

    const session = await project.pty(["claude"], { hold: true });
    expect(await project.probe(session, "after-rebuild", "echo ok")).toMatch(/^ok\n/);
    await project.end(session);
  });

  test("stop --force ends a live session's CLI and every VM of the project; stop with nothing running says so", async () => {
    const session = await project.pty(["claude"], { hold: true });
    const pid = project.daemonPid() as number;
    project.ok(["stop", "--force"]);
    const code = await session.exited;
    expect(code).not.toBe(0);
    await waitFor("the stopped daemon to exit", () => !processAlive(pid), 60_000);
    await waitFor("every VM helper of the project to end", () => processesMentioning(project.paths.vmDir).length === 0, 60_000);
    expect(project.ok(["stop"]).output).toMatch(/no runtime to stop/);
  });

  test("destroy refuses while a session lives; then removes the converted disks and the OAuth disk, ends every VM, and leaves the project files", async () => {
    const session = await project.pty(["claude"], { hold: true });
    const refused = project.run(["destroy"]);
    expect(refused.status).not.toBe(0);
    expect(refused.output).toMatch(/nothing was destroyed/);
    expect(fs.readdirSync(imagesDir(project.stateDir)).some((n) => n.endsWith(".ext4"))).toBe(true);
    await project.end(session);
    await waitFor("no live session", () => liveSessionIds().length === 0, 60_000);

    const destroyed = project.run(["destroy"]);
    expect(destroyed.status, shown(destroyed)).toBe(0);
    expect(project.daemonPid()).toBeUndefined();
    await waitFor("every VM helper of the project to end", () => processesMentioning(project.paths.vmDir).length === 0, 60_000);
    expect(fs.existsSync(imagesDir(project.stateDir)) && fs.readdirSync(imagesDir(project.stateDir)).length > 0).toBe(false);
    expect(fs.existsSync(path.join(project.stateDir, OAUTH_DISK_FILE))).toBe(false);
    expect(fs.existsSync(path.join(project.projectRoot, ".runfree/network-policy.json"))).toBe(true);
  });
});
