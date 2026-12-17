// The host-side work of a VM session launch before any lock (VM runtime plan
// WP6.5; vm-session.ts has the order). The steps are today's startup steps
// that do not reach a container runtime, run in the same order: the same
// approval review and control preparation, git layout, agent state, sandbox
// git config, dependency overlays and runtime plan. Docker then only builds
// the agent image (D34), and the converter turns it into the VM disk
// (VM-IC-1). Nothing here holds the project lifecycle lock: like today's
// Docker build, a conversion that races a destroy only adds a cache entry the
// next gc, rebuild or destroy removes (plan Phase 4 hand-offs).

import fs from "node:fs";

import { validateNetworkPolicy } from "@runfree/runtime-contracts/network-policy";

import { readActiveEffectiveControl } from "../control/effective.ts";
import { prepareEffectiveControlsForLaunch } from "../control/workflow.ts";
import { CliError } from "../errors.ts";
import { projectHasRegisteredHostServicePorts, recordProjectHostServicePorts } from "../host-service-registry.ts";
import { projectHash } from "../project-identity.ts";
import { emptyDependencyOverlayPlan, prepareDependencyOverlayPlanResult } from "../runtime/dependency-overlays.ts";
import { prepareGitRepositoryLayoutResult, probeHostGitRelativeWorktrees, refuseGitLayoutUnusableByHostGit } from "../runtime/git-layout.ts";
import { ensureVmSessionAgentImage, RuntimeImageBuildStatus } from "../runtime/images.ts";
import { createRuntimePlan, runtimeContextFromPlan } from "../runtime/plan.ts";
import { writeProjectRecoveryPointer } from "../runtime/recovery.ts";
import { sessionContainerTemplateForRuntimePlan } from "../runtime/session-container-template.ts";
import { assertSafeRuntimePolicyPath, ensureAgentState, ensureSandboxGitConfig } from "../runtime/state.ts";
import type { RuntimeContext, RuntimeIO } from "../runtime/types.ts";
import { warn } from "../warnings.ts";
import { canOpenKvmDevice, chooseAccelerator } from "./accel.ts";
import { agentVmSharesForMounts } from "./agent-vm-spec.ts";
import { locateVmParts } from "./assets.ts";
import { assertVmBackendHost } from "./host-support.ts";
import { convertImage } from "./image-convert.ts";
import { VM_PARTS_MANIFEST } from "./parts-manifest.generated.ts";
import { projectCaPaths } from "./projectd/proxy-authority.ts";
import { ensureVmFolder, projectdPaths, projectdVmFolders } from "./projectd/state.ts";
import type { VmPreparedSession } from "./vm-session.ts";

export type VmSessionPrepareOptions = Readonly<{
  verbose?: boolean;
  useApprovedPolicy?: boolean;
  /** `runfree rebuild`: Docker rebuilds the project image even when a cached one matches. */
  forceImageBuild?: boolean;
  /**
   * Runs right after the effective policy generation is selected, before any
   * image work, as the Docker start's `afterControlSelection` does. A nonzero
   * status ends the prepare with `VmSessionPrepareHookRefusal`; the hook
   * prints its own refusal.
   */
  afterControlSelection?: () => Promise<number>;
}>;

/** A refusal with the exit status today's startup gives it (a declined review, a failed build). */
export class VmSessionPrepareStatus extends CliError {}

/** `afterControlSelection` refused with this status; its message is already printed. */
export class VmSessionPrepareHookRefusal extends CliError {}

// Host-service registry refresh (today's `refreshHostServicesAtLaunch`
// without the Docker published-port probe): keeps the host-global registry
// current, so a forward or callback never shadows a port this project
// approved. A failure only warns, as today.
async function refreshHostServiceRegistry(context: RuntimeContext): Promise<void> {
  try {
    const effectivePolicy = readActiveEffectiveControl(context.project)?.policy;
    const hostServices = effectivePolicy ? validateNetworkPolicy(effectivePolicy).hostServices : {};
    const env = context.env ?? process.env;
    const projectId = projectHash(context.projectRoot);
    const ports = Array.from(new Set(Object.values(hostServices).map((entry) => entry.port))).sort((a, b) => a - b);
    if (ports.length > 0 || projectHasRegisteredHostServicePorts(env, projectId)) {
      await recordProjectHostServicePorts(env, { id: projectId, root: context.projectRoot }, ports);
    }
  } catch (error) {
    warn(`host-service re-check failed: ${error instanceof Error ? error.message : String(error)}`);
  }
}

function buildImage(plan: Parameters<typeof ensureVmSessionAgentImage>[0], io: RuntimeIO, force: boolean, verbose: boolean | undefined): ReturnType<typeof ensureVmSessionAgentImage> {
  try {
    return ensureVmSessionAgentImage(plan, { io, force, ...(verbose === undefined ? {} : { verbose }) });
  } catch (error) {
    if (error instanceof RuntimeImageBuildStatus) throw new VmSessionPrepareStatus(error.message, error.status);
    throw error;
  }
}

/** Converts the agent image into this project's cached VM disk (VM-IC-1, VM-IC-3); a cache hit converts nothing. */
export async function convertVmAgentImage(context: RuntimeContext, imageId: string): Promise<Awaited<ReturnType<typeof convertImage>>> {
  const paths = projectdPaths(projectHash(context.projectRoot), context.env ?? process.env);
  ensureVmFolder(paths);
  return convertImage({
    imageId,
    folders: projectdVmFolders(paths),
    parts: locateVmParts(VM_PARTS_MANIFEST, process.execPath),
    // Linux checks KVM before the cache lookup, as before; macOS has no KVM and
    // rf-vz takes no accelerator.
    ...(process.platform === "darwin" ? {} : { accel: chooseAccelerator({ env: {}, canOpenKvm: () => canOpenKvmDevice() }) }),
  });
}

/**
 * `runfree rebuild`'s image step (spec §14, D34): the runtime plan, then
 * Docker builds the agent image with `force` as today's rebuild does, so a
 * change to a file a wide build context copies in reaches the next session
 * (docs/cli.md). Runs before the rebuild takes the lifecycle lock, like
 * today's build; the conversion runs after it.
 */
export async function buildVmAgentImage(context: RuntimeContext, io: RuntimeIO, options: Readonly<{ force: boolean; verbose?: boolean }>): Promise<string> {
  assertVmBackendHost();
  const plan = createRuntimePlan({ ...context, dependencyOverlayPlan: emptyDependencyOverlayPlan(context.projectRoot) }, { dockerSubnets: [], persistNetwork: false });
  return buildImage(plan, io, options.force, options.verbose).id;
}

export async function prepareVmSession(context: RuntimeContext, io: RuntimeIO, options: VmSessionPrepareOptions = {}): Promise<VmPreparedSession> {
  // Host checks first: a host that cannot run the VM backend refuses before any review or build.
  assertVmBackendHost();
  const hostGit = probeHostGitRelativeWorktrees(context, io);
  refuseGitLayoutUnusableByHostGit(context.projectRoot, hostGit);
  try {
    await prepareEffectiveControlsForLaunch(context, io, { useApprovedPolicy: options.useApprovedPolicy });
  } catch (error) {
    const status = error && typeof error === "object" && "status" in error && typeof error.status === "number" ? error.status : 1;
    throw new VmSessionPrepareStatus(error instanceof Error ? error.message : String(error), status);
  }
  if (options.afterControlSelection) {
    const status = await options.afterControlSelection();
    if (status !== 0) throw new VmSessionPrepareHookRefusal("the start was refused after its policy generation was selected", status);
  }
  const initialPlan = createRuntimePlan({ ...context, dependencyOverlayPlan: emptyDependencyOverlayPlan(context.projectRoot) }, { dockerSubnets: [], persistNetwork: false });
  const gitLayout = prepareGitRepositoryLayoutResult(runtimeContextFromPlan(initialPlan), hostGit);
  const gitContext = runtimeContextFromPlan({ ...initialPlan, gitLayout: gitLayout.plan, gitRepositoryShape: gitLayout.shape }, { gitLayoutPlanChanged: gitLayout.changed });
  assertSafeRuntimePolicyPath(gitContext);
  ensureAgentState(gitContext);
  writeProjectRecoveryPointer(gitContext);
  await refreshHostServiceRegistry(gitContext);
  ensureSandboxGitConfig(gitContext, io, hostGit);
  const overlays = prepareDependencyOverlayPlanResult(gitContext, io);
  const plan = {
    ...createRuntimePlan({ ...gitContext, dependencyOverlayPlan: overlays.plan }, { dockerSubnets: [], persistNetwork: false }),
    gitLayout: gitLayout.plan,
    gitRepositoryShape: gitLayout.shape,
  };
  const planContext = runtimeContextFromPlan(plan, { dependencyOverlayPlanChanged: overlays.changed, gitLayoutPlanChanged: gitLayout.changed });

  const image = buildImage(plan, io, options.forceImageBuild === true, options.verbose);
  const converted = await convertVmAgentImage(context, image.id);

  const template = sessionContainerTemplateForRuntimePlan(plan);
  return Object.freeze({
    context: planContext,
    projectId: plan.projectId,
    image: { id: image.id },
    disk: converted.disk,
    imageConfig: converted.config,
    template,
    shares: agentVmSharesForMounts(template.mounts),
    identity: {
      sessionAgentGenerationDigest: plan.generationV2.sessionAgent.sessionAgentGenerationDigest,
      controlPlaneGenerationDigest: plan.generationV2.controlPlane.controlPlaneGenerationDigest,
      admissionContractEpoch: plan.generationV2.controlPlane.admissionContractEpoch,
    },
  });
}

/**
 * The project proxy CA certificate the guest installs (VM-AG-3). projectd
 * pushes the pair to the proxy VM from the same folder; the key is never read
 * here.
 */
export function readProjectProxyCaCert(context: RuntimeContext): string {
  const file = projectCaPaths(projectdPaths(projectHash(context.projectRoot), context.env ?? process.env).stateDir).cert;
  try {
    return fs.readFileSync(file, "utf8");
  } catch (error) {
    throw new CliError(`the session did not start: the project proxy CA certificate ${file} cannot be read (${(error as NodeJS.ErrnoException).code ?? (error as Error).message})`);
  }
}
