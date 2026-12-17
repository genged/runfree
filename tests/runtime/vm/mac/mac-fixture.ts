// Host fixture of the macOS VM suite (`make test-runtime-vm-mac`; plan
// phase M, M1). The Linux fixture (../fixture.ts) builds its parts with
// Docker, makes its image with mkfs.ext4 and boots QEMU under rfconfine;
// none of that exists on a Mac. This one takes what the Linux host made:
//
//   RUNFREE_VM_PARTS_DIR   a complete darwin-arm64 parts folder,
//                          <prefix>/libexec/runfree/<version> (`make
//                          vm-parts-darwin-arm64` on Linux, then
//                          scripts/vm-parts-darwin-host.ts add-helpers here)
//   RUNFREE_VM_TEST_IMAGE  the agent test image (`make
//                          vm-test-image-darwin-arm64` on Linux)
//   RUNFREE_VZ_SPIKE=1     the developer gate of the macOS VM launcher
//   RUNFREE_VM_PROXY_BUILD optional: the proxy build label of the parts
//                          folder's proxy (the bundle's `proxy-build` file);
//                          the proxy files compare `hello` against it
//
// `boot()` and `bootProxy()` start one VM through the production macOS
// launcher (VzLauncher: host gate, part hashes, exact rf-vz argv, the
// session disk's APFS clone, BootConsole) and attach the production host
// muxes, as the Linux fixture's `boot()` and `bootProxy()` do through
// startQemu: the boot proof first, then `rf.ctl` and `rf.net`. macOS has no
// netns proof and no QMP (coverage.ts).
//
// Everything it makes is under one short root in /private/tmp
// (`rfvm-mac-<vitest pid>-XXXXXX`; sun_path is 103 bytes on macOS): an
// install prefix holding an APFS clone (`cp -c`) of the parts folder, checked
// against its SHA256SUMS; a clone of the image; the projectd state folder;
// the consoles. dispose() kills what is left and removes the root;
// leftoverMacFixtureState() is the leak check after each file (no folder, no
// process naming the root).

import childProcess, { type ChildProcess } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

import { MUX_SERVICES } from "@runfree/runtime-contracts/vm-mux-frames";

import { locateVmParts, verifyVmParts, VM_PART_AGENT_INITRD, VM_PART_KERNEL_IMAGE, VM_PART_PROXY_IMAGE, type VmParts, type VmPartsManifest } from "../../../../packages/cli/src/vm/assets.ts";
import type { BootConsole } from "../../../../packages/cli/src/vm/console.ts";
import { captureExec, type CapturedExec, type ExecRequest } from "../../../../packages/cli/src/vm/exec-client.ts";
import type { LaunchedVm } from "../../../../packages/cli/src/vm/launcher.ts";
import { HostMux, type HostMuxOptions, type MuxStream } from "../../../../packages/cli/src/vm/mux.ts";
import { PROXY_VM_KERNEL_ARG } from "../../../../packages/cli/src/vm/qemu.ts";
import { ensureVmFolder, projectdPathsForVmDir, type ProjectdPaths } from "../../../../packages/cli/src/vm/projectd/state.ts";
import { PROXY_VM_FOLDER, sessionVmFolderName } from "../../../../packages/cli/src/vm/sockets.ts";
import { DEFAULT_VZ_LAUNCHER_DEPS, VzLauncher, type VzShare, type VzStart } from "../../../../packages/cli/src/vm/vz-launcher.ts";
import { checkVmPartsFolder } from "../../../../scripts/vm-parts.ts";
import { shortTmpRoot } from "../../../support/short-tmp.ts";
import { AGENT_UID, AGENT_VM_CPUS, AGENT_VM_MEMORY_MIB, GUEST_BUSYBOX, GUEST_PATH, PROXY_VM_CPUS, PROXY_VM_MEMORY_MIB, SHARE_TAG, waitFor, withDeadline } from "../fixture.ts";

export const MAC_FIXTURE_PREFIX = `rfvm-mac-${process.ppid}-`;

const BOOT_DEADLINE_MS = 60_000;
const STEP_DEADLINE_MS = 20_000;

function need(name: string): string {
  const v = process.env[name];
  if (v === undefined || v === "") throw new Error(`${name} is not set: run the macOS VM suite through \`make test-runtime-vm-mac\` (see the Makefile)`);
  return v;
}

/** `/bin/cp -c -R`: an APFS clone of a file or tree (no data copied on APFS). */
function cloneTree(from: string, to: string): void {
  const r = childProcess.spawnSync("/bin/cp", ["-c", "-R", from, to], { encoding: "utf8" });
  if (r.status !== 0) throw new Error(`cp -c -R ${from} ${to} failed: ${r.stderr}`);
}

function readConsole(file: string): string {
  try {
    return fs.readFileSync(file, "latin1");
  } catch {
    return "";
  }
}

/** One rf-vz helper as spawned: the VM's own process, a child of this one (D30; no rfconfine waiter). */
export type MacHelper = { readonly name: string; pid: number; stderr: string; exited: boolean };

/** One share folder; all of a boot's folders go under the one tag SHARE_TAG (D31). */
export type MacShare = Readonly<{ name: string; hostPath: string; readOnly: boolean }>;

export type MacBootOptions = Readonly<{
  /** Fail-only kernel test args (`rftest=breaklock`). */
  kernelArgs?: readonly string[];
  /** Pre-seeds the console path with this text before the boot (SEC-9 stale line). */
  staleConsole?: string;
  /** Share folders under SHARE_TAG; default: none. */
  shares?: readonly MacShare[];
  /** The image disk, attached as a per-session APFS clone; default: the fixture's agent image. */
  disk?: string;
  /** Wait for `[init] LOCKED` and both muxes; default true. */
  ready?: boolean;
  /** The agent rf.net mux's guest-open handler (the relay in production); default: reset. */
  onNetOpen?: (stream: MuxStream) => void;
  /** The agent rf.ctl mux's guest-open handler; the VM-MX-7 table allows none. */
  onCtlOpen?: (stream: MuxStream) => void;
  onRefused?: (port: "rf.ctl" | "rf.net", verdict: Parameters<NonNullable<HostMuxOptions["onRefused"]>>[0], service: number) => void;
}>;

/** The macOS counterpart of the Linux fixture's AgentVm: `rfvz` in place of `qemu` and `virtiofsd`. */
export type MacAgentVm = {
  readonly slot: number;
  readonly sessionDir: string;
  readonly consolePath: string;
  readonly console: BootConsole;
  readonly rfvz: MacHelper;
  /** Resolves when rf-vz is gone (by itself, killed, or after `stop`): the launcher's `exited`. */
  readonly exited: Promise<void>;
  ctl?: HostMux;
  netMux?: HostMux;
  readonly violations: Error[];
  consoleText(): string;
  openExec(): MuxStream;
  exec(argv: readonly string[], options?: Partial<ExecRequest> & { stdin?: string; timeoutMs?: number }): Promise<CapturedExec>;
  sh(script: string, options?: Partial<ExecRequest> & { stdin?: string; timeoutMs?: number }): Promise<CapturedExec>;
  stop(): Promise<void>;
};

export type MacProxyVm = {
  readonly consolePath: string;
  readonly console: BootConsole;
  readonly rfvz: MacHelper;
  ctl?: HostMux;
  net?: HostMux;
  readonly violations: Error[];
  consoleText(): string;
  /** One control request (JSON line) on a fresh control stream; resolves with the reply line, parsed. */
  control(request: Readonly<Record<string, unknown>>): Promise<Record<string, unknown>>;
  stop(): Promise<void>;
};

export class MacVmFixture {
  readonly root: string;
  readonly execPath: string;
  readonly manifest: VmPartsManifest;
  readonly paths: ProjectdPaths;
  readonly imagePath: string;
  /** The parts folder's proxy build label, when RUNFREE_VM_PROXY_BUILD names it. */
  readonly proxyBuild: string | undefined;
  /** Every rf-vz spawn of boot() and bootProxy(), in order (a refused start spawns nothing). */
  readonly spawned: string[] = [];
  readonly vms = new Set<MacAgentVm>();
  readonly proxies = new Set<MacProxyVm>();
  #boots = 0;

  private constructor(root: string) {
    this.root = root;
    if (process.platform !== "darwin" || process.arch !== "arm64") throw new Error(`the macOS VM suite runs on Apple Silicon Macs, not ${process.platform} ${process.arch}`);
    if (process.env.RUNFREE_VZ_SPIKE !== "1") throw new Error("RUNFREE_VZ_SPIKE=1 is not set: run the macOS VM suite through `make test-runtime-vm-mac`");
    const source = path.resolve(need("RUNFREE_VM_PARTS_DIR"));
    const image = path.resolve(need("RUNFREE_VM_TEST_IMAGE"));
    const version = path.basename(source);
    // The prefix layout locateVmParts reads: <prefix>/bin/runfree, <prefix>/libexec/runfree/<version>/.
    const prefix = path.join(root, "prefix");
    fs.mkdirSync(path.join(prefix, "bin"), { recursive: true, mode: 0o755 });
    fs.mkdirSync(path.join(prefix, "libexec/runfree"), { recursive: true, mode: 0o755 });
    this.execPath = path.join(prefix, "bin/runfree");
    fs.writeFileSync(this.execPath, "#!/bin/sh\nexit 1\n", { mode: 0o755 });
    const parts = path.join(prefix, "libexec/runfree", version);
    cloneTree(source, parts);
    childProcess.execFileSync("chmod", ["-R", "go-w", prefix]);
    // The whole folder against its SHA256SUMS, as a complete darwin-arm64 folder (rf-vz in).
    this.manifest = checkVmPartsFolder(parts, version, "darwin-arm64");
    const stateDir = path.join(root, "state");
    this.paths = projectdPathsForVmDir(stateDir, path.join(stateDir, "vm"));
    ensureVmFolder(this.paths);
    // The image beside the state folder: one APFS volume, as the session disk clone needs.
    this.imagePath = path.join(root, "image", "agent.ext4");
    fs.mkdirSync(path.dirname(this.imagePath), { mode: 0o755 });
    cloneTree(image, this.imagePath);
    fs.chmodSync(this.imagePath, 0o644);
    fs.mkdirSync(path.join(root, "logs"), { mode: 0o700 });
    const label = process.env.RUNFREE_VM_PROXY_BUILD;
    this.proxyBuild = label === undefined || label === "" ? undefined : label;
  }

  static create(): MacVmFixture {
    const root = fs.realpathSync(fs.mkdtempSync(path.join(shortTmpRoot(), MAC_FIXTURE_PREFIX)));
    try {
      return new MacVmFixture(root);
    } catch (error) {
      fs.rmSync(root, { recursive: true, force: true });
      throw error;
    }
  }

  /** The installed parts folder (a test may change it; `reinstallParts` puts it back). */
  get partsDir(): string {
    return path.join(this.root, "prefix/libexec/runfree", this.manifest.version);
  }

  /** The manifest with the proxy build label, as a release build compiles it in (the label only when known). */
  get manifestWithProxyBuild(): VmPartsManifest {
    return this.proxyBuild === undefined ? this.manifest : { ...this.manifest, proxyBuild: this.proxyBuild };
  }

  /** Located parts of this fixture's install prefix (the real `locateVmParts`). */
  parts(): VmParts {
    return locateVmParts(this.manifest, this.execPath);
  }

  /** Puts back a clean clone of the parts folder after a test changed it. */
  reinstallParts(): void {
    childProcess.execFileSync("chmod", ["-R", "u+w", this.partsDir]);
    fs.rmSync(this.partsDir, { recursive: true, force: true });
    cloneTree(path.resolve(need("RUNFREE_VM_PARTS_DIR")), this.partsDir);
    childProcess.execFileSync("chmod", ["-R", "go-w", this.partsDir]);
    checkVmPartsFolder(this.partsDir, this.manifest.version, "darwin-arm64");
  }

  /** Fresh share folders under the root (never inside `vm/`). */
  makeShare(name: string): string {
    const dir = path.join(this.root, "shares", name);
    fs.mkdirSync(dir, { recursive: true, mode: 0o755 });
    return dir;
  }

  /** The slot of the latest boot. */
  get lastSlot(): number {
    return this.#boots;
  }

  sessionDirFor(slot: number): string {
    return path.join(this.paths.vmDir, sessionVmFolderName(slot, (0xa00000 + slot).toString(16)));
  }

  /** One rf-vz through the production launcher, its spawn recorded and its stderr kept. */
  #start(label: string, spec: VzStart): { launched: LaunchedVm; helper: MacHelper } {
    const helper: MacHelper = { name: label, pid: -1, stderr: "", exited: false };
    const launcher = new VzLauncher({
      ...DEFAULT_VZ_LAUNCHER_DEPS,
      // As production (no stdin, an empty environment), plus stderr kept for failure messages.
      spawn: (argv) => {
        this.spawned.push("rf-vz");
        const child: ChildProcess = childProcess.spawn(argv[0] as string, argv.slice(1), { stdio: ["ignore", "pipe", "pipe"], env: {} });
        helper.pid = child.pid ?? -1;
        child.stderr?.on("data", (chunk: Buffer) => {
          if (helper.stderr.length < 16 * 1024) helper.stderr += chunk.toString("utf8");
        });
        child.once("close", () => {
          helper.exited = true;
        });
        return child;
      },
    });
    return { launched: launcher.start(spec), helper };
  }

  /** Boots one agent VM through rf-vz; on any failure the VM is stopped before this rejects. */
  async boot(options: MacBootOptions = {}): Promise<MacAgentVm> {
    this.#boots += 1;
    const slot = this.#boots;
    const sessionDir = this.sessionDirFor(slot);
    const scratchDir = path.join(sessionDir, "scratch");
    const consolePath = path.join(this.root, "logs", `console-${slot}`);
    if (options.staleConsole !== undefined) fs.writeFileSync(consolePath, options.staleConsole);
    const shares = options.shares ?? [];
    const vzShares: VzShare[] = shares.length === 0 ? [] : [{ tag: SHARE_TAG, dirs: shares.map((s) => ({ name: s.name, path: s.hostPath, readOnly: s.readOnly })) }];
    const vm: Partial<MacAgentVm> & { violations: Error[] } = { slot, sessionDir, consolePath, violations: [], consoleText: () => readConsole(consolePath) };
    let launched: LaunchedVm | undefined;
    const stop = async (): Promise<void> => {
      vm.ctl?.close();
      vm.netMux?.close();
      await launched?.stop();
      fs.rmSync(sessionDir, { recursive: true, force: true });
      this.vms.delete(vm as MacAgentVm);
    };
    vm.stop = stop;
    this.vms.add(vm as MacAgentVm);
    try {
      const parts = this.parts();
      fs.mkdirSync(sessionDir, { mode: 0o700 });
      fs.mkdirSync(scratchDir, { mode: 0o700 });
      // start() runs the host gate, the part hashes and the argv checks before the clone, the console file or rf-vz.
      const started = this.#start(`rf-vz s${slot}`, {
        parts,
        kernel: VM_PART_KERNEL_IMAGE,
        initrd: VM_PART_AGENT_INITRD,
        consolePath,
        scratchDir,
        kernelArgs: options.kernelArgs ?? [],
        memoryMiB: AGENT_VM_MEMORY_MIB,
        cpus: AGENT_VM_CPUS,
        disks: [{ path: options.disk ?? this.imagePath, mode: "snapshot" }],
        shares: vzShares,
        transport: { dir: sessionDir },
      });
      launched = started.launched;
      const helper = started.helper;
      const bootConsole = launched.console;
      Object.assign(vm, { rfvz: helper, console: bootConsole, exited: launched.exited });
      // The boot proof: the first `[init]` line of this boot's console stream.
      await waitFor(`the boot proof of s${slot}`, () => bootConsole.proof !== "pending" || helper.exited, BOOT_DEADLINE_MS);
      if (options.ready === false) return vm as MacAgentVm;
      if (bootConsole.proof !== "locked") throw new Error(`s${slot} did not lock: first [init] line ${JSON.stringify(bootConsole.proofLine)}; rf-vz stderr: ${helper.stderr}`);
      const stopOnViolation = launched;
      const onViolation = (error: Error): void => {
        vm.violations.push(error);
        void stopOnViolation.stop();
      };
      vm.ctl = new HostMux({
        path: launched.transportSockets["rf.ctl"],
        vm: "agent",
        port: "rf.ctl",
        onOpen: options.onCtlOpen ?? ((s) => s.destroy()),
        onViolation,
        onRefused: (verdict, service) => options.onRefused?.("rf.ctl", verdict, service),
      });
      vm.netMux = new HostMux({
        path: launched.transportSockets["rf.net"],
        vm: "agent",
        port: "rf.net",
        onOpen: options.onNetOpen ?? ((s) => s.destroy()),
        onViolation,
        onRefused: (verdict, service) => options.onRefused?.("rf.net", verdict, service),
      });
      vm.ctl.start();
      vm.netMux.start();
      await withDeadline(`the rf.ctl and rf.net mux sync of s${slot}`, Promise.all([vm.ctl.whenReady(), vm.netMux.whenReady()]), BOOT_DEADLINE_MS);
      const ctl = vm.ctl;
      vm.openExec = () => ctl.open(MUX_SERVICES.exec);
      vm.exec = (argv, o = {}) => {
        const request: ExecRequest = { argv, uid: o.uid ?? AGENT_UID, gid: o.gid ?? AGENT_UID, cwd: o.cwd ?? "/", env: o.env ?? { PATH: GUEST_PATH } };
        return captureExec(ctl.open(MUX_SERVICES.exec), request, {
          label: argv.join(" "),
          timeoutMs: o.timeoutMs ?? STEP_DEADLINE_MS,
          ...(o.stdin === undefined ? {} : { stdin: Buffer.from(o.stdin) }),
        });
      };
      vm.sh = (script, o = {}) => (vm.exec as MacAgentVm["exec"])([GUEST_BUSYBOX, "sh", "-c", script], o);
      return vm as MacAgentVm;
    } catch (error) {
      await stop();
      throw error;
    }
  }

  /** Boots the proxy VM from the shipped arm64 image through rf-vz, up to vm-entry's control receiver. */
  async bootProxy(): Promise<MacProxyVm> {
    const consolePath = path.join(this.root, "logs", "console-proxy");
    const dir = path.join(this.paths.vmDir, PROXY_VM_FOLDER);
    const vm: Partial<MacProxyVm> & { violations: Error[] } = { consolePath, violations: [], consoleText: () => readConsole(consolePath) };
    let launched: LaunchedVm | undefined;
    const stop = async (): Promise<void> => {
      vm.ctl?.close();
      vm.net?.close();
      await launched?.stop();
      fs.rmSync(dir, { recursive: true, force: true });
      this.proxies.delete(vm as MacProxyVm);
    };
    vm.stop = stop;
    this.proxies.add(vm as MacProxyVm);
    try {
      const parts = this.parts();
      const [image] = verifyVmParts(parts, [VM_PART_PROXY_IMAGE]);
      fs.mkdirSync(dir, { mode: 0o700 });
      const started = this.#start("rf-vz proxy", {
        parts,
        kernel: VM_PART_KERNEL_IMAGE,
        initrd: VM_PART_AGENT_INITRD,
        consolePath,
        kernelArgs: [PROXY_VM_KERNEL_ARG],
        memoryMiB: PROXY_VM_MEMORY_MIB,
        cpus: PROXY_VM_CPUS,
        disks: [{ path: image as string, mode: "ro" }],
        shares: [],
        transport: { dir },
      });
      launched = started.launched;
      const helper = started.helper;
      const bootConsole = launched.console;
      Object.assign(vm, { rfvz: helper, console: bootConsole });
      await waitFor("the boot proof of the proxy VM", () => bootConsole.proof !== "pending" || helper.exited, BOOT_DEADLINE_MS);
      if (bootConsole.proof !== "locked") throw new Error(`the proxy VM did not lock: first [init] line ${JSON.stringify(bootConsole.proofLine)}; rf-vz stderr: ${helper.stderr}`);
      const stopOnViolation = launched;
      const onViolation = (error: Error): void => {
        vm.violations.push(error);
        void stopOnViolation.stop();
      };
      const sockets = launched.transportSockets;
      const mux = (port: "rf.ctl" | "rf.net") =>
        // No host services approved: every guest open on rf.net is reset.
        new HostMux({ path: sockets[port], vm: "proxy", port, approvedHostServices: () => new Set<number>(), onOpen: (s) => s.destroy(), onViolation });
      vm.ctl = mux("rf.ctl");
      vm.net = mux("rf.net");
      vm.ctl.start();
      vm.net.start();
      await withDeadline("the proxy VM's rf.ctl and rf.net mux sync", Promise.all([vm.ctl.whenReady(), vm.net.whenReady()]), BOOT_DEADLINE_MS);
      const ctl = vm.ctl;
      vm.control = (request) =>
        withDeadline(
          `the proxy VM's reply to ${String(request.op)}`,
          new Promise<Record<string, unknown>>((resolve, reject) => {
            const stream = ctl.open(MUX_SERVICES.control);
            let text = "";
            stream.on("data", (chunk: Buffer) => {
              text += chunk.toString("utf8");
              const end = text.indexOf("\n");
              if (end >= 0) {
                stream.destroy();
                try {
                  resolve(JSON.parse(text.slice(0, end)) as Record<string, unknown>);
                } catch (error) {
                  reject(error);
                }
              }
            });
            stream.once("error", reject);
            stream.once("close", () => reject(new Error(`control stream closed before a reply: ${JSON.stringify(text)}`)));
            stream.write(`${JSON.stringify(request)}\n`);
          }),
          STEP_DEADLINE_MS,
        );
      return vm as MacProxyVm;
    } catch (error) {
      await stop();
      throw error;
    }
  }

  /** Stops every VM this fixture booted, then `dispose()`. */
  async disposeVms(): Promise<void> {
    for (const vm of [...this.proxies]) await vm.stop();
    for (const vm of [...this.vms]) await vm.stop();
    this.dispose();
  }

  /** Kills every process that still names the root, then removes it. */
  dispose(): void {
    for (const pid of processesNaming(this.root)) {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        // Gone already.
      }
    }
    fs.rmSync(this.root, { recursive: true, force: true });
  }
}

/** Live processes whose command line names a path under `prefix` (`ps`, as macOS has no /proc). */
export function processesNaming(prefix: string): number[] {
  const r = childProcess.spawnSync("/bin/ps", ["-axww", "-o", "pid=", "-o", "args="], { encoding: "utf8", env: { LC_ALL: "C" } });
  if (r.status !== 0) throw new Error(`ps failed: ${r.stderr}`);
  const found: number[] = [];
  for (const line of r.stdout.split("\n")) {
    const m = /^\s*(\d+)\s+(.*)$/.exec(line);
    if (m === null) continue;
    const pid = Number(m[1]);
    if (pid !== process.pid && (m[2] as string).includes(prefix)) found.push(pid);
  }
  return found;
}

/** The full command line of one process (`ps -o args=`), or undefined when it is gone. */
export function processArgs(pid: number): string | undefined {
  const r = childProcess.spawnSync("/bin/ps", ["-ww", "-o", "args=", "-p", String(pid)], { encoding: "utf8", env: { LC_ALL: "C" } });
  return r.status === 0 ? r.stdout.trim() : undefined;
}

/** The leak check: no fixture root and no process naming one is left. */
export function leftoverMacFixtureState(): string[] {
  const base = shortTmpRoot();
  const left: string[] = [];
  for (const entry of fs.readdirSync(base)) if (entry.startsWith(MAC_FIXTURE_PREFIX)) left.push(path.join(base, entry));
  for (const pid of processesNaming(path.join(base, MAC_FIXTURE_PREFIX))) left.push(`pid ${pid}`);
  return left;
}
