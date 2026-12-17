// S7 parity: one mount planner feeds both backends. For each project fixture
// the Docker mount list (`createSessionContainerTemplate(..).mounts`) and the
// VM share list (`planAgentVmShares`) name the same host paths with the same
// read-only flags; the only mount the VM leaves out is the CA folder its
// guest writes itself. A fixture the planner refuses is refused for both,
// before either list exists.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, test } from "vitest";

import type { ProjectInfo } from "../config.ts";
import type { DependencyOverlayPlan } from "../runtime/dependency-overlays.ts";
import { prepareGitRepositoryLayoutResult, type RuntimeGitLayoutPlan } from "../runtime/git-layout.ts";
import { createSessionContainerTemplate, type SessionContainerTemplateInput } from "../runtime/session-container-template.ts";
import type { RuntimeContext } from "../runtime/types.ts";
import { agentVmSharesForMounts, parseAgentVmSpec, planAgentVmShares, VM_GUEST_OWNED_TARGETS } from "./agent-vm-spec.ts";

let tmp: string;

beforeEach(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rf-vm-share-parity-")));
});

afterEach(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

// ------------------------------------------------------------ fixtures

function writeCommonConfig(gitCommonDir: string): void {
  fs.writeFileSync(path.join(gitCommonDir, "config"), "[extensions]\n\trelativeWorktrees = true\n[worktree]\n\tuseRelativePaths = true\n");
}

function plainRepo(): string {
  const root = path.join(tmp, "plain");
  fs.mkdirSync(path.join(root, ".git", "objects", "info"), { recursive: true });
  fs.writeFileSync(path.join(root, ".git", "config"), "");
  return root;
}

/** `<base>/<wt>` is a relative linked worktree of `<base>/repo`; nested when `wt` is inside `repo`. */
function linkedWorktree(wt: string): { main: string; worktree: string; gitDir: string } {
  const main = path.join(tmp, "repo");
  const worktree = path.join(tmp, wt);
  const common = path.join(main, ".git");
  const gitDir = path.join(common, "worktrees", "feature");
  fs.mkdirSync(worktree, { recursive: true });
  fs.mkdirSync(gitDir, { recursive: true });
  fs.mkdirSync(path.join(common, "objects", "info"), { recursive: true });
  fs.writeFileSync(path.join(worktree, ".git"), `gitdir: ${path.relative(worktree, gitDir)}\n`);
  fs.writeFileSync(path.join(gitDir, "commondir"), "../..\n");
  fs.writeFileSync(path.join(gitDir, "gitdir"), `${path.relative(gitDir, path.join(worktree, ".git"))}\n`);
  writeCommonConfig(common);
  return { main, worktree, gitDir };
}

/** The project state folder as the CLI lays it out: folders and the three single files. */
function projectInfo(projectRoot: string): ProjectInfo {
  const state = path.join(tmp, "state");
  const runfreeDir = path.join(projectRoot, ".runfree");
  const paths = {
    runfreeDir,
    agentEnvPath: path.join(runfreeDir, "config", "agent.env"),
    claudeConfigPath: path.join(state, "claude-json", "claude.json"),
    claudeMcpConfigPath: path.join(state, "mounts", "claude-mcp.json"),
    claudeDir: path.join(state, "claude"),
    codexDir: path.join(state, "codex"),
    configPath: path.join(runfreeDir, "runfree.json"),
    controlDir: path.join(state, "control"),
    gitConfigPath: path.join(state, "gitconfig"),
    inboxDir: path.join(state, "inbox"),
    projectCodexDirMaskPath: path.join(state, "mounts", "project-codex-mask"),
    proxyCaCertDir: path.join(state, "proxy-ca", "public"),
    proxyCaKeyDir: path.join(state, "proxy-ca", "private"),
    sessionsDir: path.join(state, "sessions"),
    stateDir: state,
  };
  for (const dir of ["claude", "claude-json", "codex", "pi", "antigravity-config", "antigravity-gemini", "inbox", "mounts/project-codex-mask", "proxy-ca/public", "proxy-ca/private", "control"]) fs.mkdirSync(path.join(state, dir), { recursive: true });
  for (const file of [paths.claudeConfigPath, paths.claudeMcpConfigPath, paths.gitConfigPath]) fs.writeFileSync(file, "{}\n", { mode: 0o600 });
  return { config: { version: 4, project: {}, agents: {}, runtime: {} }, paths } as unknown as ProjectInfo;
}

function overlays(projectRoot: string, mode: "auto" | "off"): DependencyOverlayPlan {
  return {
    version: 1,
    projectRoot,
    workspaceHash: "0123456789ab",
    mode,
    packageManagers: ["pnpm"],
    roots: [],
    workspaceRoots: [],
    overlays: [{ path: path.join(projectRoot, "node_modules"), hostRelativePath: "node_modules", volume: "runfree-deps-0123456789ab-node-modules", reason: "pnpm workspace root" }],
    ignoredCandidates: [],
    warnings: [],
    storeVolumes: [{
      ecosystem: "javascript",
      storeName: "pnpm",
      packageManager: "pnpm",
      volume: "runfree-deps-0123456789ab-pnpm-store",
      target: "/home/agent/.local/share/pnpm/store",
      environment: { NPM_CONFIG_STORE_DIR: "/home/agent/.local/share/pnpm/store" },
    }],
    installCommands: [],
  } as DependencyOverlayPlan;
}

function templateInput(projectRoot: string, gitLayout: RuntimeGitLayoutPlan, overlayMode: "auto" | "off"): SessionContainerTemplateInput {
  return {
    projectRoot,
    project: projectInfo(projectRoot),
    composeProjectName: "runfree-0123456789ab",
    gitLayout,
    dependencyOverlays: overlays(projectRoot, overlayMode),
    runtimeEnvironment: {
      RUNFREE_PROJECT_NAME: "p",
      RUNFREE_PROJECT_CONTAINER_ROOT: gitLayout.containerProjectRoot,
      RUNFREE_PROJECT_COMPAT_ROOT: "/workspace",
      RUNFREE_PROJECT_PHYSICAL_ROOT: gitLayout.containerProjectRoot,
      RUNFREE_PROXY_IP: "172.31.90.10",
    },
    hostServices: {},
    selectedAgentEnvironment: { displayPath: "/host/effective/agent.env", source: "" },
  };
}

/** Both backends from one project root: the shared layout step, then each backend's list. */
function bothBackends(projectRoot: string, overlayMode: "auto" | "off" = "auto") {
  const context = { projectRoot, project: { paths: { stateDir: path.join(tmp, "state") } } } as RuntimeContext;
  const layout = prepareGitRepositoryLayoutResult(context).plan;
  const input = templateInput(projectRoot, layout, overlayMode);
  const docker = createSessionContainerTemplate(input).mounts;
  const vm = planAgentVmShares(input);
  return { layout, docker, vm };
}

type Row = Readonly<{ source: string; target: string; readOnly: boolean }>;
const rows = (list: readonly Row[]): Row[] => list.map(({ source, target, readOnly }) => ({ source, target, readOnly }));

function expectParity(r: ReturnType<typeof bothBackends>): void {
  const docker = rows(r.docker.filter((m) => !VM_GUEST_OWNED_TARGETS.includes(m.target)));
  expect(rows(r.vm)).toEqual(docker);
  // The one documented difference: the CA folder the guest writes (VM-AG-3).
  expect(r.docker.filter((m) => VM_GUEST_OWNED_TARGETS.includes(m.target)).map((m) => m.target)).toEqual(["/etc/proxy-ca"]);
  // Kinds follow the mount: volumes stay volumes, binds become dir or file shares by what the host path is.
  for (const share of r.vm) {
    const mount = r.docker.find((m) => m.target === share.target);
    expect(share.kind).toBe(mount?.type === "volume" ? "volume" : fs.lstatSync(share.source).isFile() ? "file" : "dir");
  }
  // projectd accepts exactly what the CLI sends.
  expect(parseAgentVmSpec({ disk: "/images/agent.img", shares: r.vm })).toEqual({ disk: "/images/agent.img", shares: r.vm });
}

// ------------------------------------------------------------ tests

describe("S7: the VM share list and the Docker mount list come from one planner", () => {
  test("plain repository: workspace, agent state, file mounts (VM-AG-5a) and overlays", () => {
    const root = plainRepo();
    const r = bothBackends(root);
    expect(r.layout.kind).toBe("workspace");
    expectParity(r);
    const byTarget = Object.fromEntries(r.vm.map((s) => [s.target, s]));
    expect(byTarget["/workspace"]).toMatchObject({ kind: "dir", source: root, readOnly: false });
    // The read-write file sits alone in its own folder, which the VM shares (VM-AG-5a, claude-json.ts).
    expect(byTarget["/home/agent/.claude.json"]).toMatchObject({ kind: "file", source: path.join(tmp, "state", "claude-json", "claude.json"), readOnly: false });
    for (const s of r.vm) if (s.kind === "file" && !s.readOnly) expect(fs.readdirSync(path.dirname(s.source))).toEqual([path.basename(s.source)]);
    expect(byTarget["/home/agent/.gitconfig"]).toMatchObject({ kind: "file", source: path.join(tmp, "state", "gitconfig"), readOnly: true });
    expect(byTarget["/runfree/mcp/claude.json"]).toMatchObject({ kind: "file", readOnly: true });
    expect(byTarget["/workspace/node_modules"]).toMatchObject({ kind: "volume", source: "runfree-0123456789ab_runfree-deps-0123456789ab-node-modules", readOnly: false });
    // No share is the state folder or holds its control/, proxy-ca/private or sessions.
    const state = path.join(tmp, "state");
    for (const s of r.vm) if (s.kind !== "volume") expect(s.source === state || state.startsWith(`${s.source}/`)).toBe(false);
  });

  test("overlays off: no volume on either side", () => {
    const r = bothBackends(plainRepo(), "off");
    expectParity(r);
    expect(r.vm.some((s) => s.kind === "volume")).toBe(false);
  });

  test("linked worktree outside the main checkout: worktree and common Git folder", () => {
    const { main, worktree } = linkedWorktree("wt/feature");
    const r = bothBackends(worktree);
    expect(r.layout.kind).toBe("relative-linked");
    expectParity(r);
    expect(r.vm.filter((s) => s.source === worktree || s.source === path.join(main, ".git")).map((s) => s.readOnly)).toEqual([false, false]);
  });

  test("nested worktree, launched from the worktree and from the main checkout", () => {
    const { main, worktree } = linkedWorktree("repo/.worktrees/feature");
    const fromWorktree = bothBackends(worktree);
    expect(fromWorktree.layout.kind).toBe("relative-linked");
    expectParity(fromWorktree);
    const fromMain = bothBackends(main);
    expect(fromMain.layout.kind).toBe("workspace");
    expectParity(fromMain);
  });

  test.each([
    [
      "a symlinked .git",
      () => {
        const root = path.join(tmp, "linked");
        fs.mkdirSync(root);
        fs.writeFileSync(path.join(tmp, "secret"), "gitdir: /x\n");
        fs.symlinkSync(path.join(tmp, "secret"), path.join(root, ".git"));
        return root;
      },
      /\.git must not be a symlink/,
    ],
    [
      "a bad worktree backlink",
      () => {
        const { worktree, gitDir } = linkedWorktree("wt/feature");
        fs.writeFileSync(path.join(gitDir, "gitdir"), "../../../../elsewhere/.git\n");
        return worktree;
      },
      /backlink gitdir/,
    ],
  ])("%s: the planner refuses, so neither backend gets a list", (_what, make, reason) => {
    const root = make();
    expect(() => bothBackends(root)).toThrow(reason);
  });

  test("a bind source that is a link or a special file is refused on the VM side (never followed)", () => {
    const outside = path.join(tmp, "outside");
    fs.mkdirSync(outside);
    fs.symlinkSync(outside, path.join(tmp, "link"));
    const bind = (source: string) => [{ type: "bind" as const, source, target: "/x", readOnly: true, noCopy: false }];
    expect(() => agentVmSharesForMounts(bind(path.join(tmp, "link")))).toThrow(/is not a folder or a regular file/);
    expect(() => agentVmSharesForMounts(bind(path.join(tmp, "missing")))).toThrow(/cannot be read/);
  });
});

describe("parseAgentVmSpec: projectd's shape check", () => {
  const share = (over: Record<string, unknown> = {}) => ({ name: "m0", kind: "dir", source: "/work", target: "/workspace", readOnly: false, ...over });
  test.each([
    ["not an object", null],
    ["an extra field", { disk: "/d", shares: [], extra: 1 }],
    ["a relative disk", { disk: "d.img", shares: [] }],
    ["a disk with a comma (QEMU option injection)", { disk: "/d,readonly=off", shares: [] }],
    ["too many shares", { disk: "/d", shares: Array.from({ length: 257 }, (_, i) => share({ name: `m${i}`, target: `/t${i}` })) }],
    ["a bad share name", { disk: "/d", shares: [share({ name: "../x" })] }],
    ["a repeated name", { disk: "/d", shares: [share(), share({ target: "/other" })] }],
    ["a repeated target", { disk: "/d", shares: [share(), share({ name: "m1" })] }],
    ["an unnormalized source", { disk: "/d", shares: [share({ source: "/work/../etc" })] }],
    ["a bad volume name", { disk: "/d", shares: [share({ kind: "volume", source: "../x" })] }],
    ["a root target", { disk: "/d", shares: [share({ target: "/" })] }],
    ["a non-boolean readOnly", { disk: "/d", shares: [share({ readOnly: "yes" })] }],
    ["the guest-owned CA target", { disk: "/d", shares: [share({ target: "/etc/proxy-ca" })] }],
  ])("refuses %s", (_what, value) => {
    expect(parseAgentVmSpec(value)).toMatchObject({ ok: false, code: "bad-request" });
  });

  test("accepts dir, file and volume shares", () => {
    const spec = { disk: "/d.img", shares: [share(), share({ name: "m1", kind: "file", source: "/s/gitconfig", target: "/home/agent/.gitconfig", readOnly: true }), share({ name: "m2", kind: "volume", source: "runfree-a_b.c", target: "/w/node_modules" })] };
    expect(parseAgentVmSpec(spec)).toEqual(spec);
  });
});
