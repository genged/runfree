// Production dependencies of a VM session launch (vm-session.ts): the
// project lifecycle lock, the daemon, setPolicy, the token sync and the run.

import crypto from "node:crypto";

import type { ControlActivationResult } from "../control/activation.ts";
import { readActiveControlSelection } from "../control/effective.ts";
import type { RuntimeContext, RuntimeIO } from "../runtime/types.ts";
import type { ProjectdConnection } from "./projectd/client.ts";
import { runVmSession } from "./session-run.ts";
import type { VmLifecycleDeps } from "./vm-lifecycle.ts";
import type { VmDaemon } from "./vm-backend.ts";
import { registeredHostServicePorts, type VmSessionLaunchDeps } from "./vm-session.ts";

export function launchDepsFor(o: Readonly<{
  lifecycle: VmLifecycleDeps;
  start(context: RuntimeContext): Promise<VmDaemon>;
  connect(context: RuntimeContext): Promise<ProjectdConnection>;
  setPolicy(context: RuntimeContext, io: RuntimeIO): Promise<ControlActivationResult>;
  readCa(context: RuntimeContext): string;
}>): VmSessionLaunchDeps {
  return Object.freeze({
    lifecycleLock: (context: RuntimeContext) => o.lifecycle.lifecycleLock(context),
    lockBlocker: (context: RuntimeContext) => o.lifecycle.lockBlocker(context),
    start: o.start,
    connect: o.connect,
    setPolicy: o.setPolicy,
    // The source-truth admin sync (each push bound to the observed proxy boot,
    // CRED-3). It runs before the launch takes the lifecycle lock, so, as a
    // Docker launch does, it waits out a control lock another launch holds.
    syncTokens: (context: RuntimeContext, io: RuntimeIO, verbose: boolean) => io.admin({ kind: "token-sync", verbose, controlLockWait: true }, context),
    registeredHostPorts: registeredHostServicePorts,
    selectedGeneration: (context: RuntimeContext) => readActiveControlSelection(context.project)?.controlGeneration,
    readCa: o.readCa,
    run: runVmSession,
    now: () => new Date(),
    randomSuffix: () => {
      const test = process.env.RUNFREE_TEST_SESSION_RANDOM;
      return test !== undefined && /^[a-z0-9]{6,32}$/.test(test) ? test : crypto.randomBytes(3).toString("hex");
    },
  });
}
