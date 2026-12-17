// Whether this project has a live agent session, on either backend (VM
// runtime plan WP6.5). Docker sessions are host lifecycle records
// (`activeLifecycleSessions`); VM sessions live only in the project daemon
// (spec VM-PD-4a), which reports them in `hello`. The host-side consumers
// that must not act beside a live session (the startup capture of desired
// policy, POL-4; the launch's join of the selected generation) ask here.
//
// A VM daemon that does not answer counts as live (R-2): its sessions may
// be running.

import { activeLifecycleSessions } from "./sessions.ts";
import type { RuntimeContext } from "./types.ts";

export type VmLiveSessions =
  | Readonly<{ kind: "none" }>
  | Readonly<{ kind: "live"; count: number }>
  /**
   * `hung`: a daemon holds its lock but does not answer, and `runfree stop
   * --force` reclaims it. Otherwise the reason (an unsafe `vm/` folder, SEC-12)
   * names its own reclaim; `stop --force` meets the same folder check.
   */
  | Readonly<{ kind: "unknown"; reason: string; hung: boolean }>;

/** The VM backend's live sessions; `none` on the Docker backend. Never starts a daemon. */
export async function vmLiveSessions(context: RuntimeContext): Promise<VmLiveSessions> {
  const { runtimeBackendName } = await import("./backend.ts");
  if (runtimeBackendName() !== "vm") return { kind: "none" };
  const { vmProjectLiveSessions } = await import("../vm/vm-backend.ts");
  return vmProjectLiveSessions(context);
}

/** Docker lifecycle sessions or VM daemon sessions; an unanswering VM daemon counts as live. */
export async function projectHasLiveSessions(context: RuntimeContext): Promise<boolean> {
  if (activeLifecycleSessions(context).length > 0) return true;
  return (await vmLiveSessions(context)).kind !== "none";
}
