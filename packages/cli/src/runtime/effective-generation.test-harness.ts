import fs from "node:fs";
import path from "node:path";

import {
  runtimeGenerationManifestPath,
  runtimeMaterializationRoot,
  selectEffectiveRuntimeGeneration,
  serializeRuntimeGenerationManifest,
  sha256Digest,
  type RuntimeGenerationManifest,
} from "./component-state.ts";
import { activeRuntimePlanFromContext, type ActiveRuntimePlan } from "./plan.ts";
import type { RuntimeContext } from "./types.ts";
import { withoutFsync } from "../../../../tests/support/without-fsync.ts";

/**
 * Publishes and selects the runtime generation a startup would record for this
 * context, without Docker: the package runtime tree with the plan's rendered
 * Compose file, its manifest, and the effective pointer. Tests that
 * fake a running proxy need it, because admin validation reads only the
 * effective generation.
 */
export function selectEffectiveRuntimeGenerationForTest(context: RuntimeContext): ActiveRuntimePlan {
  const plan = activeRuntimePlanFromContext(context);
  // Already resolved from a selected generation: its digest is the one this
  // would select again, so the pointer and the plan read back from it would
  // both come out unchanged. Callers ask once per faked Docker call, and the
  // repeat cost a second plan and two fsyncs each time.
  if (plan.activeRuntime.state === "effective") return plan;
  const { stateDir } = context.project.paths;
  const digest = plan.components.materializationDigest;
  const manifest: RuntimeGenerationManifest = {
    schemaVersion: 1,
    projectId: plan.projectId,
    composeProject: plan.composeProjectName,
    components: plan.components,
    images: { agent: plan.activeRuntime.agentImage, proxy: plan.activeRuntime.proxyImage },
    renderedComposeSha256: sha256Digest(plan.renderedCompose),
  };
  const root = runtimeMaterializationRoot(stateDir, digest);
  if (!fs.existsSync(runtimeGenerationManifestPath(stateDir, digest))) {
    // The same tree a startup materializes: the package runtime's agent and
    // proxy folders and input lock, with the rendered Compose file.
    fs.mkdirSync(root, { recursive: true, mode: 0o700 });
    // (The repo's development runtime keeps no proxy folder beside it.)
    for (const entry of ["agent", "proxy", "runtime-inputs.lock.json"]) {
      const source = path.join(plan.baseRuntimeRoot, entry);
      if (fs.existsSync(source)) fs.cpSync(source, path.join(root, entry), { recursive: true });
    }
    fs.mkdirSync(path.join(root, "agent"), { recursive: true });
    fs.writeFileSync(path.join(root, "agent", "compose.yaml"), plan.renderedCompose);
    fs.writeFileSync(runtimeGenerationManifestPath(stateDir, digest), serializeRuntimeGenerationManifest(manifest), { mode: 0o600 });
  }
  // Fixture state: the pointer write is not what any caller tests.
  withoutFsync(() => selectEffectiveRuntimeGeneration(stateDir, digest));
  return activeRuntimePlanFromContext(context);
}
