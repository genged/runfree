// Test support: a project's host state as the CLI leaves it (an effective
// proxy generation under control/effective/proxy and a CA under proxy-ca).
// Shared by the projectd unit tests and the VM live suite.

import childProcess from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { EFFECTIVE_CONTROL_COMPILER_VERSION } from "@runfree/runtime-contracts/effective-control";
import { validateNetworkPolicy } from "@runfree/runtime-contracts/network-policy";

import { hostEffectiveProxyRoot, projectCaPaths } from "./proxy-authority.ts";

const digest = (source: string): string => `sha256:${crypto.createHash("sha256").update(source).digest("hex")}`;

export type TestPolicy = Readonly<{
  hosts?: readonly string[];
  hostServices?: Readonly<Record<string, { target: "host-loopback"; port: number }>>;
  /** Per-host request rules, as in the effective `network-policy.json`. */
  requests?: Readonly<Record<string, Readonly<Record<string, unknown>>>>;
  writeApproval?: "allow" | "ask" | "deny";
  /** Proxy-managed tokens, as in the effective `network-policy.json` (`tokens.<name>.credentials`). */
  tokens?: Readonly<Record<string, Readonly<{ description: string; credentials: readonly Readonly<{ host: string; header: string; scheme: string }>[] }>>>;
}>;

/** Publishes one generation and selects it; returns its control generation. */
export function publishTestGeneration(stateDir: string, policy: TestPolicy = {}): string {
  const root = hostEffectiveProxyRoot(stateDir);
  const networkSource = `${JSON.stringify({
    hosts: policy.hosts ?? ["api.example.com"],
    ...(policy.requests ? { requests: policy.requests } : {}),
    ...(policy.writeApproval ? { writeApproval: policy.writeApproval } : {}),
    ...(policy.hostServices ? { hostServices: policy.hostServices } : {}),
    ...(policy.tokens ? { tokens: policy.tokens } : {}),
  }, null, 2)}\n`;
  const oauthSource = `${JSON.stringify({ providers: {} }, null, 2)}\n`;
  const policyGeneration = validateNetworkPolicy(JSON.parse(networkSource)).generation;
  const controlGeneration = digest(`${networkSource}${oauthSource}`);
  const folder = path.join(root, "generations", controlGeneration.slice("sha256:".length));
  fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(folder, "network-policy.json"), networkSource);
  fs.writeFileSync(path.join(folder, "oauth-mediation-policy.json"), oauthSource);
  const manifest = `${JSON.stringify({
    schemaVersion: 1,
    compilerVersion: EFFECTIVE_CONTROL_COMPILER_VERSION,
    controlGeneration,
    policyGeneration,
    files: { "network-policy.json": digest(networkSource), "oauth-mediation-policy.json": digest(oauthSource) },
  }, null, 2)}\n`;
  fs.writeFileSync(path.join(folder, "manifest.json"), manifest);
  const active = { schemaVersion: 1, controlGeneration, proxyManifestDigest: digest(manifest), hostManifestDigest: `sha256:${"b".repeat(64)}` };
  const tmp = path.join(root, `.active-${process.pid}`);
  fs.writeFileSync(tmp, `${JSON.stringify(active, null, 2)}\n`);
  fs.renameSync(tmp, path.join(root, "active.json"));
  return controlGeneration;
}

/** An RSA CA (mockttp signs leaves with RSA keys) minted by openssl, in the project's proxy-ca folders. */
export function mintTestProjectCa(stateDir: string): void {
  const paths = projectCaPaths(stateDir);
  fs.mkdirSync(path.dirname(paths.cert), { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.dirname(paths.key), { recursive: true, mode: 0o700 });
  childProcess.execFileSync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", paths.key, "-out", paths.cert,
    "-subj", "/CN=runfree-test-proxy-ca", "-days", "2", "-addext", "basicConstraints=critical,CA:TRUE",
    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
  ], { stdio: "ignore" });
  fs.chmodSync(paths.key, 0o600);
}
