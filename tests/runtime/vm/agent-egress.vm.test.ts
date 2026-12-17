// What leaves an agent VM, live (VM runtime spec SEC-1, SEC-3, VM-MX-5,
// VM-MX-7, VM-BR-4, VM-T-3, VM-T-1 `real`; plan WP3.4).
//
//   SEC-1   fixture image, production session (projectd attach + CLI session run):
//           guest root writes its own mux frames → the host mux resets every
//           open but egress before any forward; no network route at all
//   real    the project agent image (converted by the production pipeline),
//           the real proxy VM and dialer: Claude Code and Codex reach their
//           API hosts through the proxy and get the API's own auth error
//   SEC-3   same session: a proxy-injected test token reaches the upstream,
//           and nothing in the agent VM (env, disk, shares) holds it
//   VM-T-3  the real image's session entry is the repo's, byte for byte

import childProcess from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { MUX_SERVICES, sessionService } from "@runfree/runtime-contracts/vm-mux-frames";
import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { ensureClaudeJson, claudeJsonPath } from "../../../packages/cli/src/claude-json.ts";
import { agentRuntimeImageTag } from "../../../packages/cli/src/agent-image.ts";
import { BASE_AGENT_ENVIRONMENT, DEFAULT_AGENT_PLACEHOLDER_ENVIRONMENT } from "../../../packages/cli/src/runtime/agent-env.ts";
import { chooseAccelerator, canOpenKvmDevice } from "../../../packages/cli/src/vm/accel.ts";
import type { AgentVmShare } from "../../../packages/cli/src/vm/agent-vm-spec.ts";
import { locateVmParts } from "../../../packages/cli/src/vm/assets.ts";
import { convertImage, type ImageConvertResult } from "../../../packages/cli/src/vm/image-convert.ts";
import { ensureProjectProxyCa } from "../../../packages/cli/src/vm/project-ca.ts";
import { projectCaPaths } from "../../../packages/cli/src/vm/projectd/proxy-authority.ts";
import type { Projectd } from "../../../packages/cli/src/vm/projectd/daemon.ts";
import type { TestPolicy } from "../../../packages/cli/src/vm/projectd/proxy-authority.test-harness.ts";
import { projectdVmFolders } from "../../../packages/cli/src/vm/projectd/state.ts";
import { devPartsManifest, leftoverFixtureState, processesMentioning, REPO_ROOT, VmFixture, waitFor } from "./fixture.ts";
import { type LiveClient, liveClient, LiveProject, LIVE_BUILD } from "./projectd-live.ts";
import { prepareSessionProject, sessionBody, type SessionProjectLayout, startLiveSession, startSessionDaemon } from "./session-run-live.ts";

const HOST_SERVICE_5432 = MUX_SERVICES.hostServiceBase + 5432;
/** Every service id a guest might try, except egress (SEC-1's list). */
const FORBIDDEN = [MUX_SERVICES.dialer, MUX_SERVICES.control, sessionService(1), HOST_SERVICE_5432, MUX_SERVICES.exec, MUX_SERVICES.ingress];

describe("SEC-1: the agent VM opens no stream but egress, and has no network", () => {
  // Made in beforeAll, so a run filtered to the other describe makes (and leaks) nothing.
  let fixture: VmFixture | undefined;
  const guestOpens: { port: string; service: number; verdict: string }[] = [];
  const proxyOpens: number[] = [];
  let daemon: Projectd | undefined;
  let session: Awaited<ReturnType<typeof startLiveSession>>;

  beforeAll(async () => {
    fixture = VmFixture.create();
    const layout: SessionProjectLayout = { root: fixture.root, xdg: path.join(fixture.root, "s"), execPath: fixture.execPath, image: fixture.imagePath };
    const project = prepareSessionProject(layout);
    daemon = await startSessionDaemon(layout, { guestOpens, proxyOpens });
    session = await startLiveSession({ paths: project.paths, body: sessionBody(1, project.shares, layout.image), caPem: project.caPem, args: ["/rftest/agent", "wait"] });
    await session.started();
  });
  afterAll(async () => {
    await session?.end();
    await daemon?.stop("test end");
    await fixture?.dispose();
    expect(leftoverFixtureState()).toEqual([]);
  });

  const guestRoot = async (argv: string[]) => {
    const r = await session.exec(argv);
    return { status: r.status, out: r.stdout.toString(), err: r.stderr.toString() };
  };

  test("guest root's own mux frames (not the bridge's): every open but egress is reset by the host before any forward", async () => {
    // rf.ctl: the guest may open nothing, egress included (VM-MX-7).
    const ctl = await guestRoot(["/rftest/guest_mux_open", "rf.ctl", "1000001", ...[...FORBIDDEN, MUX_SERVICES.egress].map(String)]);
    expect(ctl.out, ctl.err).toMatch(/\nsent\n$/);
    // rf.net: egress first (the positive control: the same tool's open is handed on), then every other id.
    const net = await guestRoot(["/rftest/guest_mux_open", "rf.net", "2000001", ...[MUX_SERVICES.egress, ...FORBIDDEN].map(String)]);
    expect(net.out, net.err).toMatch(/\nsent\n$/);
    const deadline = Date.now() + 20_000;
    while (guestOpens.length < 2 * FORBIDDEN.length + 2 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 20));
    const of = (port: string, verdict: string) => guestOpens.filter((o) => o.port === port && o.verdict === verdict).map((o) => o.service);
    expect(of("rf.ctl", "forbidden")).toEqual([...FORBIDDEN, MUX_SERVICES.egress]);
    expect(of("rf.net", "forbidden")).toEqual(FORBIDDEN);
    // Handed on: only the one egress open, and the relay opened only this slot's session stream for it.
    expect(guestOpens.filter((o) => o.verdict === "handed-on")).toEqual([{ port: "rf.net", service: MUX_SERVICES.egress, verdict: "handed-on" }]);
    expect(proxyOpens).toEqual([sessionService(1)]);
    // A refusal is not a violation: the session goes on.
    expect((await guestRoot(["/run/rf/busybox", "echo", "still-here"])).out).toBe("still-here\n");
  });

  test("guest root has no network: only lo, no route, no address but loopback; TCP, UDP, DNS and an IP literal fail", async () => {
    const r = await guestRoot([
      "/run/rf/busybox",
      "sh",
      "-c",
      [
        "ls /sys/class/net",
        "echo routes:$(ip route | wc -l):$(ip -6 route | wc -l)",
        "ip route get 1.1.1.1 2>&1 | head -1",
        "nc -w 2 1.1.1.1 443 </dev/null >/dev/null 2>&1; echo tcp:$?",
        "printf x | nc -u -w 2 1.1.1.1 53 >/dev/null 2>&1; echo udp:$?",
        "nslookup example.com >/dev/null 2>&1; echo dns:$?",
        "wget -q -T 3 -O /dev/null http://93.184.215.14/ 2>/dev/null; echo literal:$?",
      ].join("; "),
    ]);
    const out = r.out.split("\n");
    expect(out[0]).toBe("lo");
    expect(out[1]).toBe("routes:0:0");
    expect(out[2]).toMatch(/Network is unreachable/);
    expect(out.slice(3, 7)).toEqual([
      expect.stringMatching(/^tcp:[1-9]/),
      expect.stringMatching(/^udp:[1-9]/),
      expect.stringMatching(/^dns:[1-9]/),
      expect.stringMatching(/^literal:[1-9]/),
    ]);
  });
});

// ------------------------------------------------------------ the real image

/**
 * VM-T-3: what a real agent image carries byte for byte from the repo (the
 * session entry and both agent wrappers, `packages/agent-runtime/agent`), and
 * where its agent links lead (the npm packages' own binaries). Docker
 * live-test projects swap the wrappers or the binaries for stubs, so an image
 * is real only when all of these hold.
 */
const REAL_AGENT_FILES: Readonly<Record<string, string>> = Object.freeze(
  Object.fromEntries(
    [
      ["/usr/local/libexec/runfree/session-entry", "session-entry.sh"],
      ["/usr/local/libexec/runfree/claude", "claude-runfree.sh"],
      ["/usr/local/libexec/runfree/codex", "codex-runfree.sh"],
    ].map(([guest, repo]) => [guest, crypto.createHash("sha256").update(fs.readFileSync(path.join(REPO_ROOT, "packages/agent-runtime/agent", repo as string))).digest("hex")]),
  ),
);
const REAL_AGENT_LINKS: readonly string[] = Object.freeze([
  "/opt/runfree-agent-tools/node_modules/@anthropic-ai/claude-code/bin/claude.exe",
  "/opt/runfree-agent-tools/node_modules/@openai/codex/bin/codex.js",
]);
/** Run in the image (or the guest): the three hashes, then where claude-real and codex-real lead. */
const REAL_AGENT_PROBE = `sha256sum ${Object.keys(REAL_AGENT_FILES).join(" ")}; readlink -f /usr/local/libexec/runfree/claude-real /usr/local/libexec/runfree/codex-real`;

/** VM-T-3 on the probe's output: every file equal to the repo's and both links to the real binaries. */
function realAgentFacts(out: string): { files: Record<string, string>; links: string[] } {
  const lines = out.trim().split("\n").filter(Boolean);
  const files = Object.fromEntries(lines.slice(0, 3).map((l) => { const [h, p] = l.split(/\s+/); return [p as string, h as string]; }));
  return { files, links: lines.slice(3) };
}

/**
 * The agent image to boot: `RUNFREE_VM_TEST_AGENT_IMAGE` (an image ID or
 * reference), else this build's agent runtime image (`agentRuntimeImageTag()`,
 * the image a project without its own agent Dockerfile runs). It must pass
 * the VM-T-3 probe before it is converted; it is never a fixture.
 */
function realAgentImageId(): string {
  const docker = (args: string[]) => childProcess.execFileSync("docker", args, { encoding: "utf8", timeout: 120_000 }).trim();
  const ref = process.env.RUNFREE_VM_TEST_AGENT_IMAGE || agentRuntimeImageTag();
  let id: string;
  try {
    id = docker(["image", "inspect", "--format", "{{.Id}}", ref]);
  } catch {
    throw new Error(`no local image ${ref}: run \`runfree\` once in a project (Docker backend) to build this build's agent image, or set RUNFREE_VM_TEST_AGENT_IMAGE`);
  }
  // No network, removed on exit: reads three files and two links of the image.
  const facts = realAgentFacts(docker(["run", "--rm", "--network", "none", "--entrypoint", "sh", id, "-c", REAL_AGENT_PROBE]));
  if (JSON.stringify(facts) !== JSON.stringify({ files: REAL_AGENT_FILES, links: REAL_AGENT_LINKS })) {
    throw new Error(`${ref} is not a real agent image of this repo (VM-T-3): ${JSON.stringify(facts)}`);
  }
  return id;
}

/** The Docker session env as the template renders it (each `${VAR:-default}` at its default), with placeholder API keys. */
function sessionEnvironment(sessionId: string): Record<string, string> {
  const rendered = Object.fromEntries(Object.entries(BASE_AGENT_ENVIRONMENT).map(([k, v]) => [k, v.replace(/\$\{[A-Z_]+:-([^}]*)\}/g, "$1")]));
  return {
    ...rendered,
    ...DEFAULT_AGENT_PLACEHOLDER_ENVIRONMENT,
    // Placeholders, never real keys: the pass condition is the API's own auth refusal.
    ANTHROPIC_API_KEY: "sk-ant-api03-runfree-placeholder-not-a-key",
    OPENAI_API_KEY: "sk-runfree-placeholder-not-a-key",
    CODEX_API_KEY: "sk-runfree-placeholder-not-a-key",
    RUNFREE_SESSION_ID: sessionId,
  };
}

/** SEC-3: the proxy injects this test token on api.github.com; it is not a real credential. */
const TEST_TOKEN = `rftest_${crypto.randomBytes(20).toString("hex")}`;
const REAL_POLICY: TestPolicy = {
  hosts: ["api.anthropic.com", "statsig.anthropic.com", "api.openai.com", "chatgpt.com", "auth.openai.com", "api.github.com"],
  writeApproval: "allow",
  tokens: { rftest: { description: "WP3.4 SEC-3 test token", credentials: [{ host: "api.github.com", header: "Authorization", scheme: "bearer" }] } },
};

describe("real: the project agent image through the real proxy VM (VM-T-1 `real`, SEC-3, VM-T-3)", () => {
  // Made in beforeAll: its folder must not exist while the SEC-1 describe checks for leftovers.
  let project: LiveProject;
  let c: LiveClient;
  let image: ImageConvertResult;
  let shares: AgentVmShare[];
  let workspace: string;
  let sessions = 0;

  beforeAll(async () => {
    project = new LiveProject();
    project.prepare(REAL_POLICY);
    // The production converter (WP2.2), into this project's state folder.
    const imageId = realAgentImageId();
    image = await convertImage({
      imageId,
      folders: projectdVmFolders(project.paths),
      parts: locateVmParts(devPartsManifest(), project.execPath),
      accel: chooseAccelerator({ env: {}, canOpenKvm: () => canOpenKvmDevice() }),
    });
    await project.start({ policy: REAL_POLICY, dialer: "real", realAgents: true });
    c = await liveClient(project.paths);
    expect(await c.call("setPolicy", { build: LIVE_BUILD })).toMatchObject({ ok: true });
    await project.dialerReady();
    // The planner's shapes: workspace (rw), the MCP config and gitconfig (ro files), ~/.claude.json (rw, own folder).
    const stateDir = project.paths.stateDir;
    workspace = path.join(project.root, "work");
    fs.mkdirSync(workspace, { recursive: true });
    fs.writeFileSync(path.join(stateDir, "mcp-claude.json"), '{"mcpServers":{}}\n');
    fs.writeFileSync(path.join(stateDir, "gitconfig"), "[user]\n\tname = agent\n");
    ensureClaudeJson(stateDir, () => undefined);
    shares = [
      { name: "m0", kind: "dir", source: workspace, target: "/workspace", readOnly: false },
      { name: "m1", kind: "file", source: path.join(stateDir, "mcp-claude.json"), target: "/runfree/mcp/claude.json", readOnly: true },
      { name: "m2", kind: "file", source: path.join(stateDir, "gitconfig"), target: "/home/agent/.gitconfig", readOnly: true },
      { name: "m3", kind: "file", source: claudeJsonPath(stateDir), target: "/home/agent/.claude.json", readOnly: false },
    ];
  }, 15 * 60_000);

  afterAll(async () => {
    c?.close();
    if (project === undefined) return;
    await project.stop();
    await waitFor("every helper to be gone", () => processesMentioning(project.root).length === 0);
    fs.rmSync(project.root, { recursive: true, force: true });
    expect(leftoverFixtureState()).toEqual([]);
  });

  /** One session of the real image through the real CLI code; the entry is the image's own session entry. */
  async function session(args: string[]) {
    sessions += 1;
    const sessionId = `rf-20261124-${(0x100 + sessions).toString(16).padStart(6, "0")}`;
    return startLiveSession({
      paths: project.paths,
      build: LIVE_BUILD,
      body: { ...sessionBody(sessions, shares, image.disk), sessionId },
      caPem: project.caPem.toString("utf8"),
      args,
      env: sessionEnvironment(sessionId),
      image: image.config,
      graceMs: 5_000,
    });
  }
  const dialerAllowed = (host: string) => project.dialerLog.some((l) => l.includes(`"kind":"allow","host":"${host}"`));

  test("VM-T-3: the booted image's session entry and agent wrappers are the repo's, and its agents the real binaries (not a fixture's stubs)", async () => {
    const s = await session(["/bin/sh", "-c", "echo started; exec sleep 600"]);
    await s.started("started", 180_000);
    const r = await s.exec(["/bin/sh", "-c", REAL_AGENT_PROBE], { env: { PATH: "/usr/bin:/bin" } });
    expect(realAgentFacts(r.stdout.toString())).toEqual({ files: REAL_AGENT_FILES, links: REAL_AGENT_LINKS });
    await s.end();
  });

  test("Claude Code reaches api.anthropic.com through the proxy and gets the API's own auth refusal", async () => {
    const s = await session(["/usr/local/bin/claude", "-p", "Reply with OK"]);
    const r = await s.result;
    const out = `${s.stdout.text()}\n${s.stderr.text()}`;
    expect(out, out).toMatch(/invalid api key|invalid x-api-key|authentication_error/i);
    expect(r.exitCode).not.toBe(0);
    expect(dialerAllowed("api.anthropic.com")).toBe(true);
  }, 5 * 60_000);

  test("Codex reaches api.openai.com through the proxy and gets the API's own auth refusal", async () => {
    const s = await session(["/usr/local/bin/codex", "exec", "--skip-git-repo-check", "Reply with OK"]);
    const r = await s.result;
    const out = `${s.stdout.text()}\n${s.stderr.text()}`;
    expect(out, out).toMatch(/401|unauthorized|invalid_api_key|incorrect api key/i);
    expect(r.exitCode).not.toBe(0);
    expect(dialerAllowed("api.openai.com")).toBe(true);
  }, 5 * 60_000);

  test("SEC-3: the proxy injects a test token on api.github.com; afterwards no process env, no file written this boot and no share holds it", async () => {
    const status = (await c.call("status")).proxy as { bootId: string; controlGeneration: string };
    expect(await c.call("setToken", { name: "rftest", data: TEST_TOKEN, bootId: status.bootId, controlGeneration: status.controlGeneration })).toMatchObject({ ok: true });
    const s = await session(["/bin/sh", "-c", "curl -sS https://api.github.com/user; echo; echo curl-done; exec sleep 600"]);
    await s.started("curl-done", 180_000);
    // Injected: GitHub saw a (bad) token, not an anonymous call ("Requires authentication").
    expect(s.stdout.text()).toMatch(/Bad credentials/);
    expect(dialerAllowed("api.github.com")).toBe(true);
    const scan = await s.exec(
      [
        "/bin/sh",
        "-c",
        [
          `T=${TEST_TOKEN}`,
          // Every process's environment.
          "for e in /proc/[0-9]*/environ; do tr '\\0' '\\n' < $e 2>/dev/null; done | grep -c \"$T\"; echo env-scanned",
          // Every file written on the disk layer or a tmpfs since boot (agent-init writes /etc/hostname at boot).
          "find / -xdev -type f -newer /etc/hostname 2>/dev/null > /tmp/.rf-new; find /tmp /run /dev/shm -type f 2>/dev/null >> /tmp/.rf-new",
          "echo files:$(wc -l < /tmp/.rf-new)",
          "xargs -d '\\n' grep -lF \"$T\" < /tmp/.rf-new 2>/dev/null; echo disk-scanned",
          // Every share as the guest sees it.
          "grep -rlF \"$T\" /workspace /runfree/mcp /home/agent/.gitconfig /home/agent/.claude.json 2>/dev/null; echo shares-scanned",
        ].join("; "),
      ],
      { env: { PATH: "/usr/bin:/bin" }, timeoutMs: 120_000 },
    );
    const out = scan.stdout.toString();
    expect(out).toMatch(/^0\nenv-scanned$/m);
    expect(out).toMatch(/^files:[1-9]\d*$/m);
    expect(out).toMatch(/\ndisk-scanned\nshares-scanned\n$/);
    expect(out).not.toMatch(/^\//m);
    // And the shares' host folders.
    const hostHits = childProcess.spawnSync("grep", ["-rlF", TEST_TOKEN, workspace, path.dirname(claudeJsonPath(project.paths.stateDir))], { encoding: "utf8" });
    expect(hostHits.stdout).toBe("");
    await s.end();
  }, 5 * 60_000);
});

describe("D37: a fresh project's proxy CA, made by the CLI on the host, is the one the guest trusts", () => {
  let project: LiveProject;
  let c: LiveClient;
  afterAll(async () => {
    c?.close();
    if (project === undefined) return;
    await project.stop();
    await waitFor("every helper to be gone", () => processesMentioning(project.root).length === 0);
    fs.rmSync(project.root, { recursive: true, force: true });
    expect(leftoverFixtureState()).toEqual([]);
  });

  test("no CA before; ensureProjectProxyCa creates it; the proxy VM boots on it; a real session's curl verifies api.github.com through the proxy", async () => {
    const policy: TestPolicy = { hosts: ["api.github.com"], writeApproval: "allow" };
    project = new LiveProject();
    project.prepare(policy, { mintCa: false });
    const ca = projectCaPaths(project.paths.stateDir);
    expect([fs.existsSync(ca.cert), fs.existsSync(ca.key)]).toEqual([false, false]);
    expect(await ensureProjectProxyCa(project.paths.stateDir)).toBe("created");
    const image = await convertImage({
      imageId: realAgentImageId(),
      folders: projectdVmFolders(project.paths),
      parts: locateVmParts(devPartsManifest(), project.execPath),
      accel: chooseAccelerator({ env: {}, canOpenKvm: () => canOpenKvmDevice() }),
    });
    await project.start({ policy, dialer: "real", realAgents: true });
    c = await liveClient(project.paths);
    expect(await c.call("setPolicy", { build: LIVE_BUILD })).toMatchObject({ ok: true });
    await project.dialerReady();
    const workspace = path.join(project.root, "work");
    fs.mkdirSync(workspace, { recursive: true });
    const sessionId = "rf-20261125-0ca0ca";
    const s = await startLiveSession({
      paths: project.paths,
      build: LIVE_BUILD,
      body: { ...sessionBody(1, [{ name: "m0", kind: "dir", source: workspace, target: "/workspace", readOnly: false }], image.disk), sessionId },
      caPem: fs.readFileSync(ca.cert, "utf8"),
      args: ["/bin/sh", "-c", "curl -sS --fail -o /dev/null -w 'tls-ok %{http_code}\\n' https://api.github.com/zen; echo curl-done; exec sleep 600"],
      env: sessionEnvironment(sessionId),
      image: image.config,
      graceMs: 5_000,
    });
    await s.started("curl-done", 180_000);
    expect(s.stdout.text(), s.stderr.text()).toMatch(/tls-ok 200/);
    // The guest's CA is the host's certificate (the guest install ends the file with a newline); its key never left the host and the proxy VM.
    const guestCa = await s.exec(["/bin/sh", "-c", "cat /etc/proxy-ca/proxy-ca.crt"], { env: { PATH: "/usr/bin:/bin" } });
    expect(guestCa.stdout.toString().trimEnd()).toBe(fs.readFileSync(ca.cert, "utf8").trimEnd());
    const keyScan = await s.exec(["/bin/sh", "-c", "grep -rl 'PRIVATE KEY' /etc/proxy-ca 2>/dev/null | wc -l"], { env: { PATH: "/usr/bin:/bin" } });
    expect(keyScan.stdout.toString().trim()).toBe("0");
    await s.end();
    // Kept on the next start: never replaced.
    expect(await ensureProjectProxyCa(project.paths.stateDir)).toBe("kept");
  }, 15 * 60_000);
});
