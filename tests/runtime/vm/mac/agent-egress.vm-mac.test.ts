// What leaves an agent VM on macOS, live: agent-egress.vm.test.ts's `real`
// and D37 describes with the agent VM, the converter VM and the proxy VM
// through rf-vz and the dialer under its Seatbelt profile (plan phase M, M1;
// MacLiveProject with realAgents and the real dialer, mac-live-project.ts).
//
//   real    the project agent image (converted by the production pipeline:
//           `docker create` (never started), `docker export`, the converter
//           VM through rf-vz, the container removed), the real proxy VM and
//           dialer: Claude Code and Codex reach their API hosts through the
//           proxy and get the API's own auth error (placeholder keys only)
//   SEC-3   same session: a proxy-injected test token (random, not a real
//           credential) reaches api.github.com, and nothing in the agent VM
//           holds it
//   VM-T-3  the real image's session entry is the repo's, byte for byte
//   D37     a fresh project CA made on the host is the one the guest trusts
//
// These reach the internet and Docker, so on a Mac they run only when asked:
// RUNFREE_VM_MAC_REAL=1, with a local agent image (this build's
// agentRuntimeImageTag(), or RUNFREE_VM_TEST_AGENT_IMAGE). Hosts, the same
// list as on Linux: the host's DNS servers (UDP 53), then api.anthropic.com,
// statsig.anthropic.com, api.openai.com, chatgpt.com, auth.openai.com and
// api.github.com (TCP 443), and whatever those agents contact on that
// allowlist. Docker objects: one `docker run --rm --network none` probe
// container per image check and one converter container per conversion
// (created, exported, removed); no image is built, pulled or removed.
//
// The SEC-1 describe (guest root's own mux frames; no network route) needs
// the guest_mux_open test tool, which the darwin test image does not carry
// (an aarch64 build is owed), so it is a skipped test here naming that.

import childProcess from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { agentRuntimeImageTag } from "../../../../packages/cli/src/agent-image.ts";
import { claudeJsonPath, ensureClaudeJson } from "../../../../packages/cli/src/claude-json.ts";
import { BASE_AGENT_ENVIRONMENT, DEFAULT_AGENT_PLACEHOLDER_ENVIRONMENT } from "../../../../packages/cli/src/runtime/agent-env.ts";
import type { AgentVmShare } from "../../../../packages/cli/src/vm/agent-vm-spec.ts";
import { convertImage, type ImageConvertResult } from "../../../../packages/cli/src/vm/image-convert.ts";
import { ensureProjectProxyCa } from "../../../../packages/cli/src/vm/project-ca.ts";
import type { TestPolicy } from "../../../../packages/cli/src/vm/projectd/proxy-authority.test-harness.ts";
import { projectCaPaths } from "../../../../packages/cli/src/vm/projectd/proxy-authority.ts";
import { projectdVmFolders } from "../../../../packages/cli/src/vm/projectd/state.ts";
import { REPO_ROOT, waitFor } from "../fixture.ts";
import { sessionBody, startLiveSession } from "../session-run-live.ts";
import { leftoverMacFixtureState, processesNaming } from "./mac-fixture.ts";
import { type LiveClient, liveClient, LIVE_BUILD, MacLiveProject } from "./mac-live-project.ts";

/** The real-image describes reach the internet and Docker: only when asked (see the header). */
const REAL = process.env.RUNFREE_VM_MAC_REAL === "1";

describe("SEC-1: the agent VM opens no stream but egress, and has no network", () => {
  test.skip("guest root's own mux frames and the no-route check need the guest_mux_open test tool, which the darwin test image does not carry (an aarch64 build is owed, M1); the no-network-device half is checked in agent-vm.vm-mac.test.ts", () => {});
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

describe.skipIf(!REAL)("real: the project agent image through the real proxy VM (VM-T-1 `real`, SEC-3, VM-T-3)", () => {
  // Made in beforeAll: its folder must not exist while the SEC-1 describe checks for leftovers.
  let project: MacLiveProject;
  let c: LiveClient;
  let image: ImageConvertResult;
  let shares: AgentVmShare[];
  let workspace: string;
  let sessions = 0;

  beforeAll(async () => {
    project = new MacLiveProject();
    project.prepare(REAL_POLICY);
    // The production converter (WP2.2), into this project's state folder.
    const imageId = realAgentImageId();
    // The converter VM through rf-vz; the guest formats its own disk (no accelerator on macOS).
    image = await convertImage({ imageId, folders: projectdVmFolders(project.paths), parts: project.fixture.parts() });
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
    await waitFor("every helper to be gone", () => processesNaming(project.root).length === 0);
    project.dispose();
    expect(leftoverMacFixtureState()).toEqual([]);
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

describe.skipIf(!REAL)("D37: a fresh project's proxy CA, made by the CLI on the host, is the one the guest trusts", () => {
  let project: MacLiveProject;
  let c: LiveClient;
  afterAll(async () => {
    c?.close();
    if (project === undefined) return;
    await project.stop();
    await waitFor("every helper to be gone", () => processesNaming(project.root).length === 0);
    project.dispose();
    expect(leftoverMacFixtureState()).toEqual([]);
  });

  test("no CA before; ensureProjectProxyCa creates it; the proxy VM boots on it; a real session's curl verifies api.github.com through the proxy", async () => {
    const policy: TestPolicy = { hosts: ["api.github.com"], writeApproval: "allow" };
    project = new MacLiveProject();
    project.prepare(policy, { mintCa: false });
    const ca = projectCaPaths(project.paths.stateDir);
    expect([fs.existsSync(ca.cert), fs.existsSync(ca.key)]).toEqual([false, false]);
    expect(await ensureProjectProxyCa(project.paths.stateDir)).toBe("created");
    const image = await convertImage({ imageId: realAgentImageId(), folders: projectdVmFolders(project.paths), parts: project.fixture.parts() });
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
