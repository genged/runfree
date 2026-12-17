// The daemon's helper processes (VM runtime spec VM-PD-6, D30).
//
// projectd is the parent of every VM helper (QEMU, virtiofsd), each spawned
// as `rfconfine run <projectd pid> …`. rfconfine sets the parent-death
// signal against that pid, so when the daemon dies by any means, even
// SIGKILL, every helper dies with it; nothing needs reclaiming. On an orderly
// stop the daemon kills them itself and waits for each to exit.

import childProcess, { type ChildProcess, type SpawnOptions } from "node:child_process";

import { type ConfineProfile, confineArgv } from "../confine.ts";

export type ChildrenDeps = Readonly<{
  pid: number;
  spawn(command: string, args: readonly string[], options: SpawnOptions): ChildProcess;
}>;

export const DEFAULT_CHILDREN_DEPS: ChildrenDeps = Object.freeze({
  pid: process.pid,
  spawn: (command: string, args: readonly string[], options: SpawnOptions) => childProcess.spawn(command, args, options),
});

export class ProjectdChildren {
  readonly #deps: ChildrenDeps;
  readonly #live = new Set<ChildProcess>();

  constructor(deps: ChildrenDeps = DEFAULT_CHILDREN_DEPS) {
    this.#deps = deps;
  }

  get size(): number {
    return this.#live.size;
  }

  /** One helper under `rfconfine run <this daemon's pid>`. No secret ever goes in its argv or env (S11). */
  spawnConfined(o: Readonly<{ rfconfine: string; profile: ConfineProfile; command: readonly string[]; stdio?: SpawnOptions["stdio"] }>): ChildProcess {
    const [command, ...args] = confineArgv({ rfconfine: o.rfconfine, parentPid: this.#deps.pid, profile: o.profile, command: o.command });
    const child = this.#deps.spawn(command as string, args, { stdio: o.stdio ?? ["ignore", "ignore", "pipe"], env: {} });
    this.#live.add(child);
    child.once("exit", () => this.#live.delete(child));
    child.once("error", () => this.#live.delete(child));
    return child;
  }

  /**
   * A helper whose full argv (already `rfconfine run <this daemon's pid> …`)
   * another module built, as `startQemu` does. Empty env, tracked like the rest.
   */
  spawnArgv(argv: readonly string[], stdio: SpawnOptions["stdio"]): ChildProcess {
    const [command, ...args] = argv;
    if (command === undefined) throw new Error("empty helper argv");
    const child = this.#deps.spawn(command, args, { stdio, env: {} });
    this.#live.add(child);
    child.once("exit", () => this.#live.delete(child));
    child.once("error", () => this.#live.delete(child));
    return child;
  }

  /** SIGKILL to every live helper, then wait for each exit. */
  async killAll(): Promise<void> {
    const waits = [...this.#live].map((child) => new Promise<void>((resolve) => {
      if (child.exitCode !== null || child.signalCode !== null) {
        resolve();
        return;
      }
      child.once("exit", () => resolve());
      child.kill("SIGKILL");
    }));
    await Promise.all(waits);
  }
}
