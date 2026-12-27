// Import boundary for the runtime backend seam (VM runtime plan, review S5).
//
// Only the Docker set may reach Docker: import `docker-client.ts`, the
// `RuntimeDocker` facade (`docker.ts`) or its builder (`adapters.ts`), or seal
// an `executable: "docker"` command. Every other module reaches the runtime
// through `backend.ts`. The allowlists below record today's Docker set; they
// may only shrink as call sites move behind the backend. A new importer fails
// here, and so does a stale entry, so each list stays exact.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

const SRC = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const GUARDED_MODULES = ["runtime/docker-client.ts", "runtime/docker.ts", "runtime/adapters.ts"] as const;

/** Modules allowed to import a guarded module. Shrink only. */
const DOCKER_IMPORT_ALLOWLIST: readonly string[] = [
  "admin/admin-core.ts",
  "admin/credential-observation.ts",
  "admin/types.ts",
  "control/activation.ts",
  "docker-backend.ts",
  "host-service-port-owner.ts",
  "runtime.ts",
  "commands/runtime.ts",
  "runtime/adapters.ts",
  "runtime/agent-exec-target.ts",
  "runtime/approvals.ts",
  "runtime/attach.ts",
  "runtime/audit.ts",
  "runtime/backend-docker.ts",
  "runtime/control-plane-effective-proof.ts",
  "runtime/control-plane-rebind-docker.ts",
  // Docker startup: reclaims a dead Compose topology (startup.ts).
  "runtime/dead-topology-reclaim.ts",
  "runtime/denial-summary.ts",
  "runtime/dependency-overlays.ts",
  "runtime/destroy.ts",
  "runtime/docker-listing.ts",
  "runtime/docker-link.ts",
  "runtime/docker.ts",
  "runtime/ephemeral-helper-residue.ts",
  "runtime/ephemeral-helper.ts",
  "runtime/forward.ts",
  "runtime/git-layout.ts",
  "runtime/headless-run-lock.ts",
  "runtime/headless-run.ts",
  "runtime/host-relay-topology.ts",
  "runtime/host-service-gateway-state.ts",
  "runtime/image-identity.ts",
  // Image building (D6): one named entry.
  "runtime/images.ts",
  "runtime/ingress-forwarder-ownership.ts",
  "runtime/ingress-forwarder.ts",
  "runtime/mcp-auth.ts",
  "runtime/probes.ts",
  "runtime/proxy-containment.ts",
  "runtime/proxy-firewall-readiness.ts",
  "runtime/rebind-trust-receipt.ts",
  "runtime/recovery.ts",
  "runtime/session-admission-driver-preflight.ts",
  "runtime/session-admission-driver.ts",
  "runtime/session-admission-pending-reclaim.ts",
  "runtime/session-admission-resume.ts",
  "runtime/session-callback-ingress.ts",
  "runtime/session-container-reconciliation.ts",
  "runtime/session-eligibility-publication.ts",
  "runtime/session-image-declarations.ts",
  "runtime/session-internal-network-baseline.ts",
  "runtime/session-mcp-callback.ts",
  "runtime/sessions.ts",
  "runtime/startup.ts",
  "runtime/state.ts",
  "runtime/stopped-selection.ts",
  "runtime/topology.ts",
  "runtime/vnc.ts",
  "runtime/warm-peer-proof.ts",
  "runtime/warm-proof.ts",
];

/** Modules allowed to seal an `executable: "docker"` command. Shrink only. */
const SEALED_DOCKER_COMMAND_ALLOWLIST: readonly string[] = [
  "runtime/headless-foreground.ts",
  "runtime/session-admission-docker-gateway.ts",
  "runtime/session-container-cleanup.ts",
  "runtime/session-container-docker.ts",
  "runtime/session-container-reconciliation.ts",
  "runtime/session-container-running-proof.ts",
  "runtime/session-container-start.ts",
  "runtime/session-file-publisher.ts",
  "runtime/session-named-volume-proof.ts",
  "runtime/session-reconcile.ts",
];

function productionModules(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...productionModules(full));
    } else if (
      entry.isFile()
      && /\.(ts|mts|tsx)$/.test(entry.name)
      && !/\.test\.ts$/.test(entry.name)
      && !/\.test-harness\.ts$/.test(entry.name)
      && !/\.fixture\.ts$/.test(entry.name)
      && !entry.name.endsWith(".d.ts")
    ) {
      out.push(full);
    }
  }
  return out;
}

// Static `import`/`export … from` specifiers and dynamic `import("…")` calls.
// Comments are stripped first so a quoted path in prose does not count.
function moduleSpecifiers(source: string): string[] {
  const code = source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/.*$/gm, "$1");
  const specifiers: string[] = [];
  for (const match of code.matchAll(/\b(?:import|export)\b[^;"'`]*?\bfrom\s*["']([^"']+)["']/g)) specifiers.push(String(match[1]));
  for (const match of code.matchAll(/\bimport\s*["']([^"']+)["']/g)) specifiers.push(String(match[1]));
  for (const match of code.matchAll(/\bimport\s*\(\s*["'`]([^"'`]+)["'`]\s*\)/g)) specifiers.push(String(match[1]));
  return specifiers;
}

function relativeToSrc(file: string): string {
  return path.relative(SRC, file).split(path.sep).join("/");
}

function importsGuardedModule(file: string, source: string): boolean {
  return moduleSpecifiers(source).some((specifier) => {
    if (!specifier.startsWith(".")) return false;
    const target = relativeToSrc(path.resolve(path.dirname(file), specifier));
    return (GUARDED_MODULES as readonly string[]).some((guarded) => target === guarded || target === guarded.replace(/\.ts$/, ".js") || target === guarded.replace(/\.ts$/, ""));
  });
}

function sealsDockerCommand(source: string): boolean {
  return /executable\s*:\s*["']docker["']/.test(source);
}

function scan(): { importers: string[]; sealers: string[] } {
  const importers: string[] = [];
  const sealers: string[] = [];
  for (const file of productionModules(SRC)) {
    const source = fs.readFileSync(file, "utf8");
    const rel = relativeToSrc(file);
    if (importsGuardedModule(file, source)) importers.push(rel);
    if (sealsDockerCommand(source)) sealers.push(rel);
  }
  return { importers: importers.sort(), sealers: sealers.sort() };
}

describe("runtime backend import boundary (S5)", () => {
  const { importers, sealers } = scan();

  it("lets only the Docker set import docker-client.ts, docker.ts or adapters.ts", () => {
    const outside = importers.filter((file) => !DOCKER_IMPORT_ALLOWLIST.includes(file));
    expect(outside, "reach Docker through runtime/backend.ts instead").toEqual([]);
  });

  it("keeps the Docker import allowlist exact: remove an entry once its module stops importing Docker", () => {
    const stale = DOCKER_IMPORT_ALLOWLIST.filter((file) => !importers.includes(file));
    expect(stale).toEqual([]);
  });

  it("lets only the sealed session commands build an executable: \"docker\" command", () => {
    expect(sealers.filter((file) => !SEALED_DOCKER_COMMAND_ALLOWLIST.includes(file))).toEqual([]);
    expect(SEALED_DOCKER_COMMAND_ALLOWLIST.filter((file) => !sealers.includes(file))).toEqual([]);
  });

  it("keeps the modules that moved behind the backend off Docker", () => {
    for (const moved of [
      "admin/credential-policy.ts",
      "admin/diagnostics.ts",
      "admin/mcp-oauth-clear.ts",
      "commands/admin/diagnostics.ts",
      "commands/admin/mcp.ts",
      "commands/app.ts",
      "commands/resume.ts",
      "commands/run.ts",
      "runtime/backend.ts",
    ]) {
      expect(importers, moved).not.toContain(moved);
    }
  });

  it("finds static, re-export and dynamic imports, and ignores comments", () => {
    expect(moduleSpecifiers([
      'import { a } from "./docker.ts";',
      'import type { B } from "./docker-client.ts";',
      'export { c } from "./adapters.ts";',
      'const d = await import("./docker.ts");',
      'import "./side-effect.ts";',
      '// import { e } from "./commented.ts";',
      '/* import { f } from "./block.ts"; */',
    ].join("\n"))).toEqual(["./docker.ts", "./docker-client.ts", "./adapters.ts", "./side-effect.ts", "./docker.ts"]);
  });
});
