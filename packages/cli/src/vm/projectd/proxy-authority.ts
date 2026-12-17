// What projectd pushes into the proxy VM, read from the project's host state
// (VM runtime spec D5, VM-PX-5, VM-PX-6; plan WP2.4).
//
//   <state>/proxy-ca/public/proxy-ca.crt     ─▶ /run/runfree-ca/public/proxy-ca.crt  (uid 1001, 0644)
//   <state>/proxy-ca/private/proxy-ca.key    ─▶ /run/runfree-ca/private/proxy-ca.key (uid 1001, 0600)
//   <state>/control/effective/proxy/          ─▶ /run/runfree-effective/
//     generations/<hex>/{manifest,network-policy,oauth-mediation-policy[,mcp-operation-policy]}.json
//     active.json                                (pushed last)
//
// These are the same files the Docker runtime bind-mounts into its proxy, so
// the CLI's activation (the "save") is one code path for both backends and
// projectd only mirrors what it finds. Every file is read without following
// a link, must be a regular single-link file under the size cap, and is
// checked before anything is pushed: the CA must parse and its key must match
// it; the generation must load with the shipped loader and every byte pushed
// must hash to what that load checked (no mixed snapshot). The proxy never
// mints its own CA in the VM (review F13): with no CA here, the boot refuses.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { loadEffectiveProxyControl } from "@runfree/runtime-contracts/effective-control";
import { sha256Digest } from "@runfree/runtime-contracts/primitives";
import { classifyVmControlWrite, PROXY_VM_PATHS, VM_CONTROL_MAX_FILE_BYTES } from "@runfree/runtime-contracts/vm-control";

import { CliError } from "../../errors.ts";
import { approvedHostServicePorts } from "./host-services.ts";

const CA_MAX_BYTES = 64 * 1024;

export type ProjectCa = Readonly<{ cert: Buffer; key: Buffer }>;

export type EffectiveGeneration = Readonly<{
  controlGeneration: string;
  policyGeneration: string;
  /** Payloads first, `active.json` last (VM-PX-5). */
  files: readonly Readonly<{ path: string; data: Buffer }>[];
  /** The dialer's allowlist (exact names, VM-DL-2). */
  allowedHosts: readonly string[];
  /** Approved host-service ports, strictly increasing (VM-HS-1). */
  hostServicePorts: readonly number[];
}>;

export function projectCaPaths(stateDir: string): Readonly<{ cert: string; key: string }> {
  return { cert: path.join(stateDir, "proxy-ca", "public", "proxy-ca.crt"), key: path.join(stateDir, "proxy-ca", "private", "proxy-ca.key") };
}

/** `projectControlPaths(stateDir).controlProxyDir` (config.ts), without loading the CLI config module. */
export function hostEffectiveProxyRoot(stateDir: string): string {
  return path.join(stateDir, "control", "effective", "proxy");
}

/** A regular single-link file, not a link, at most `max` bytes; undefined when absent. */
export function readStrictFile(file: string, max: number, uid?: number): Buffer | undefined {
  let fd: number;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return undefined;
    if (code === "ELOOP") throw new CliError(`${file} is a link; Runfree reads only regular files there`);
    throw error;
  }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1) throw new CliError(`${file} is not a regular single-link file`);
    if (uid !== undefined && stat.uid !== uid) throw new CliError(`${file} is owned by uid ${stat.uid}, not by this user`);
    if (stat.size > max) throw new CliError(`${file} is over ${max} bytes`);
    const buffer = Buffer.alloc(stat.size);
    let length = 0;
    while (length < buffer.length) {
      const read = fs.readSync(fd, buffer, length, buffer.length - length, null);
      if (read === 0) break;
      length += read;
    }
    return buffer.subarray(0, length);
  } finally {
    fs.closeSync(fd);
  }
}

/** The project CA: both files present, the certificate a CA, the key its key. */
export function readProjectCa(stateDir: string, uid: number): ProjectCa {
  const paths = projectCaPaths(stateDir);
  const cert = readStrictFile(paths.cert, CA_MAX_BYTES, uid);
  const key = readStrictFile(paths.key, CA_MAX_BYTES, uid);
  if (cert === undefined || key === undefined) {
    throw new CliError(`refusing to start the proxy VM: the project CA is missing (${cert === undefined ? paths.cert : paths.key}); the proxy never mints its own CA on the VM backend`);
  }
  let x509: crypto.X509Certificate;
  let privateKey: crypto.KeyObject;
  try {
    x509 = new crypto.X509Certificate(cert);
    privateKey = crypto.createPrivateKey(key);
  } catch (error) {
    throw new CliError(`refusing to start the proxy VM: the project CA does not parse: ${(error as Error).message}`);
  }
  if (!x509.ca) throw new CliError(`refusing to start the proxy VM: ${paths.cert} is not a CA certificate`);
  if (!x509.checkPrivateKey(privateKey)) throw new CliError(`refusing to start the proxy VM: ${paths.key} is not the key of ${paths.cert}`);
  return Object.freeze({ cert, key });
}

function vmPath(relative: string): string {
  const target = `${PROXY_VM_PATHS.effectiveRoot}/${relative}`;
  if (classifyVmControlWrite(target) === undefined) throw new CliError(`refusing to push ${relative}: not on the control write allowlist`);
  return target;
}

/**
 * The active effective generation under `root`, as pushable files. Absent
 * `active.json` → undefined (no policy saved yet). Anything inconsistent,
 * or a change while reading, is a refusal; the caller tries again later.
 */
export function readEffectiveGeneration(root: string): EffectiveGeneration | undefined {
  const activePath = path.join(root, "active.json");
  const activeBefore = readStrictFile(activePath, VM_CONTROL_MAX_FILE_BYTES);
  if (activeBefore === undefined) return undefined;
  let loaded: ReturnType<typeof loadEffectiveProxyControl>;
  try {
    loaded = loadEffectiveProxyControl(root);
  } catch (error) {
    throw new CliError(`refusing to push the effective policy: it does not load: ${(error as Error).message}`);
  }
  const { controlGeneration } = loaded.active;
  const hex = controlGeneration.slice("sha256:".length);
  const folder = path.join(root, "generations", hex);
  const manifest = readStrictFile(path.join(folder, "manifest.json"), VM_CONTROL_MAX_FILE_BYTES);
  if (manifest === undefined || sha256Digest(manifest) !== loaded.active.proxyManifestDigest) {
    throw new CliError("refusing to push the effective policy: its manifest changed while it was read; try again");
  }
  const files: { path: string; data: Buffer }[] = [{ path: vmPath(`generations/${hex}/manifest.json`), data: manifest }];
  for (const [name, digest] of Object.entries(loaded.manifest.files)) {
    const data = readStrictFile(path.join(folder, name), VM_CONTROL_MAX_FILE_BYTES);
    if (data === undefined || sha256Digest(data) !== digest) {
      throw new CliError(`refusing to push the effective policy: ${name} changed while it was read; try again`);
    }
    files.push({ path: vmPath(`generations/${hex}/${name}`), data });
  }
  const activeAfter = readStrictFile(activePath, VM_CONTROL_MAX_FILE_BYTES);
  if (activeAfter === undefined || !activeAfter.equals(activeBefore)) {
    throw new CliError("refusing to push the effective policy: active.json changed while it was read; try again");
  }
  files.push({ path: vmPath("active.json"), data: activeAfter });
  return Object.freeze({
    controlGeneration,
    policyGeneration: loaded.manifest.policyGeneration,
    files: Object.freeze(files.map((f) => Object.freeze(f))),
    allowedHosts: Object.freeze([...loaded.networkPolicy.allowedHosts]),
    hostServicePorts: Object.freeze([...approvedHostServicePorts(loaded.networkPolicy.hostServices)].sort((a, b) => a - b)),
  });
}
