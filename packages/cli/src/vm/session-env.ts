// The agent VM session's environment and in-guest trust setup (VM runtime
// spec VM-EX-5, VM-AG-3, VM-AG-7, VM-AG-9, D11, SEC-3; plan WP3.2).
//
// The session env is today's Docker session env, so both backends give the
// agent the same names and values except where the VM is different:
//
//   image Config.Env ─┐ (recorded at conversion, <state>/vm-images/<hex>.config.json)
//   Docker template   ├─▶ merged, later wins ─▶ exec S frame, uid 1000, project root
//   VM overrides      ┘   PROXY_IP=127.0.0.1, *_PROXY=http://127.0.0.1:61080,
//                         probe and relay port envs = 61080
//
// The Docker template env (`createSessionContainerTemplate(..).environment`)
// already holds only placeholders for proxy-managed tokens: real tokens never
// reach this module, and nothing here adds one (SEC-3). The proxy env vars
// only route cooperative clients; the agent VM has no network card, so the
// shim on 61080 is its only way out whatever the env says.
//
// Docker fills HOME (from the image's passwd entry for uid 1000), PATH (when
// the image sets none) and HOSTNAME itself. The VM exec sets exactly the
// env it is given (VM-EX-2), and the host never reads the image's files
// (VM-IC-2), so this module supplies them: HOME is the base image's
// `/home/agent`, which the agent state mounts already assume.
//
// The image's `User` and `WorkingDir` are recorded with its env, but a
// session does not use them, as on Docker: the session container is created
// with `--user 1000:1000 --workdir <project root>`
// (`session-container-docker.ts`), and so is the VM session (VM-AG-7).
//
// Guest CA: the project proxy CA reaches the guest over exec as root, before
// the session starts, as `agent-init.sh install-ca` stdin. The host sends a
// PEM it re-encodes from the parsed certificate, so only the certificate's
// own DER can cross; the key stays in `proxy-ca/private` on the host. The
// guest writes `/etc/proxy-ca/proxy-ca.crt` and `ca-bundle.crt` (the image's
// roots + the proxy CA), the paths the Docker env already names.

import { X509Certificate } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { CliError } from "../errors.ts";
import { BASE_AGENT_ENVIRONMENT } from "../runtime/agent-env.ts";
import { SESSION_CONTAINER_USER } from "../runtime/session-container-contract.ts";
import { exactEnvironment } from "../runtime/session-image-declarations.ts";
import type { ExecRequest } from "./exec-client.ts";

/** The in-guest proxy shim's port (D11): the agent keeps 8080 for its own servers. */
export const VM_PROXY_SHIM_PORT = 61080;
export const VM_PROXY_IP = "127.0.0.1";
/**
 * Guest loopback ports that are Runfree's own, never a forward target
 * (review L1): the egress shim, which the host-service relay (VM-AG-9) also
 * dials. A host forward is reachable by every local user, so a forward to
 * the shim would hand the session's proxy identity to them.
 */
export const VM_RESERVED_GUEST_PORTS: ReadonlySet<number> = new Set([VM_PROXY_SHIM_PORT]);

export function reservedGuestPortRefusal(port: number): string | undefined {
  return VM_RESERVED_GUEST_PORTS.has(port) ? `agent port ${port} is Runfree's own proxy port in the session; pick another --agent-port` : undefined;
}
/** Set by `agent-init.sh` (`hostname`, `/etc/hosts`); Docker names a container by its ID. */
export const VM_GUEST_HOSTNAME = "runfree";
export const VM_AGENT_HOME = "/home/agent";
/** Docker's PATH when the image sets none. */
export const VM_DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/** Read by `session-ready-probe.cts`. */
export const READY_PROBE_PORT_ENV = "RUNFREE_SESSION_READY_PROBE_PORT";
/** Read by `host-service-relay.cts`; unset → 8080, as every Docker session. */
export const RELAY_PROXY_PORT_ENV = "RUNFREE_HOST_SERVICE_RELAY_PROXY_PORT";

/** Runfree's tools in the guest tmpfs (initramfs `init` copies them there). */
export const GUEST_RF_DIR = "/run/rf";
export const GUEST_BUSYBOX = `${GUEST_RF_DIR}/busybox`;
export const GUEST_AGENT_INIT = `${GUEST_RF_DIR}/agent-init.sh`;
export const GUEST_PROXY_CA_DIR = "/etc/proxy-ca";

const [SESSION_UID, SESSION_GID] = SESSION_CONTAINER_USER.split(":").map(Number) as [number, number];

/** BASE_AGENT_ENVIRONMENT names whose Docker value is the proxy URL `http://<proxy ip>:8080`. */
export const PROXY_URL_ENV_NAMES: readonly string[] = Object.freeze(
  Object.entries(BASE_AGENT_ENVIRONMENT)
    .filter(([, value]) => /^http:\/\/\$\{RUNFREE_PROXY_IP:-[0-9.]+\}:8080$/.test(value))
    .map(([name]) => name)
    .sort(),
);

/** Every name the VM sets over the Docker template env, and its value. */
export const VM_SESSION_ENV_OVERRIDES: Readonly<Record<string, string>> = Object.freeze({
  PROXY_IP: VM_PROXY_IP,
  ...Object.fromEntries(PROXY_URL_ENV_NAMES.map((name) => [name, `http://${VM_PROXY_IP}:${VM_PROXY_SHIM_PORT}`])),
  [READY_PROBE_PORT_ENV]: String(VM_PROXY_SHIM_PORT),
  [RELAY_PROXY_PORT_ENV]: String(VM_PROXY_SHIM_PORT),
});

/** What Docker supplies when nothing else sets it; the image env and the template win over these. */
export const VM_SESSION_ENV_DEFAULTS: Readonly<Record<string, string>> = Object.freeze({
  HOME: VM_AGENT_HOME,
  HOSTNAME: VM_GUEST_HOSTNAME,
  PATH: VM_DEFAULT_PATH,
});

// ---------------------------------------------------------------- image config

/** The image's `Config.Env`, `User` and `WorkingDir`, read by `docker image inspect` of its ID when it is converted. */
export type VmImageConfig = Readonly<{
  version: 1;
  imageId: string;
  env: Readonly<Record<string, string>>;
  user: string;
  workingDir: string;
}>;

const IMAGE_ID = /^sha256:[0-9a-f]{64}$/;
const USER = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,31})?$/;
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/u;
const MAX_WORKING_DIR_BYTES = 4096;
const MAX_CONFIG_FILE_BYTES = 256 * 1024;

function refuseImage(imageId: string, detail: string): never {
  throw new CliError(`refusing to use the project image ${imageId}: ${detail}. Rebuild the image (runfree rebuild) and run runfree again.`);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * The session-relevant part of `docker image inspect`'s `Config`. Anything
 * the session could not use exactly as Docker does is refused here, before
 * any disk or VM exists: env entries that are not `NAME=value` with Docker's
 * session env rules (`exactEnvironment`), duplicates, a `User` that is not a
 * plain name or id, a relative or unnormalized `WorkingDir`.
 */
export function parseImageConfig(imageId: string, config: unknown): VmImageConfig {
  if (!IMAGE_ID.test(imageId)) refuseImage(imageId, "not a full image ID");
  if (config === null || config === undefined) return Object.freeze({ version: 1, imageId, env: Object.freeze({}), user: "", workingDir: "" });
  if (!isRecord(config)) refuseImage(imageId, "its config is not an object");
  const rawEnv = config.Env ?? [];
  if (!Array.isArray(rawEnv)) refuseImage(imageId, "Config.Env is not a list");
  const env: Record<string, string> = {};
  for (const entry of rawEnv) {
    if (typeof entry !== "string") refuseImage(imageId, "Config.Env has an entry that is not a string");
    const eq = entry.indexOf("=");
    const name = entry.slice(0, eq);
    if (eq < 1) refuseImage(imageId, `Config.Env entry ${JSON.stringify(entry.slice(0, 64))} is not NAME=value`);
    if (Object.hasOwn(env, name)) refuseImage(imageId, `Config.Env sets ${name} twice`);
    env[name] = entry.slice(eq + 1);
  }
  let checked: Record<string, string>;
  try {
    checked = exactEnvironment(env, "Config.Env");
  } catch (error) {
    refuseImage(imageId, error instanceof Error ? error.message : String(error));
  }
  const user = config.User ?? "";
  if (typeof user !== "string" || (user !== "" && !USER.test(user))) refuseImage(imageId, "Config.User is not a plain user or uid[:gid]");
  const workingDir = config.WorkingDir ?? "";
  if (typeof workingDir !== "string"
    || (workingDir !== "" && (!workingDir.startsWith("/")
      || path.posix.normalize(workingDir) !== workingDir
      || CONTROL.test(workingDir)
      || Buffer.byteLength(workingDir, "utf8") > MAX_WORKING_DIR_BYTES))) {
    refuseImage(imageId, "Config.WorkingDir is not a normalized absolute path");
  }
  return Object.freeze({ version: 1, imageId, env: Object.freeze(checked), user, workingDir });
}

/** `<state>/vm-images/<hex>.config.json`, next to the converted disk `<hex>.ext4`. */
export function imageConfigPath(imagesDir: string, imageId: string): string {
  if (!IMAGE_ID.test(imageId)) refuseImage(imageId, "not a full image ID");
  return path.join(imagesDir, `${imageId.slice("sha256:".length)}.config.json`);
}

/** Writes `config` to `file` through an exclusive temp file and a rename; never through a link. */
export function writeImageConfig(file: string, tmp: string, config: VmImageConfig): void {
  fs.rmSync(tmp, { force: true });
  const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try {
    fs.writeSync(fd, `${JSON.stringify(config)}\n`);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
}

/**
 * The recorded config of a converted image: undefined when the file is
 * missing, not a regular file, or does not parse to a config of exactly this
 * image (the caller converts again, which rewrites it).
 */
export function readImageConfig(file: string, imageId: string): VmImageConfig | undefined {
  let source: string;
  let fd: number | undefined;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size > MAX_CONFIG_FILE_BYTES) return undefined;
    source = fs.readFileSync(fd, "utf8");
  } catch {
    return undefined;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
  try {
    const parsed: unknown = JSON.parse(source);
    if (!isRecord(parsed) || parsed.version !== 1 || parsed.imageId !== imageId) return undefined;
    const keys = Object.keys(parsed).sort().join(",");
    if (keys !== "env,imageId,user,version,workingDir" || !isRecord(parsed.env)) return undefined;
    if (Object.values(parsed.env).some((value) => typeof value !== "string")) return undefined;
    return parseImageConfig(imageId, {
      Env: Object.entries(parsed.env).map(([name, value]) => `${name}=${value as string}`),
      User: parsed.user,
      WorkingDir: parsed.workingDir,
    });
  } catch {
    return undefined;
  }
}

// ---------------------------------------------------------------- session env

/**
 * The session env: Docker's defaults, the image env, the Docker session
 * template env, then the VM overrides, each later one winning, as Docker
 * merges an image env under a container's own env.
 */
export function vmSessionEnvironment(templateEnvironment: Readonly<Record<string, string>>, image: VmImageConfig): Record<string, string> {
  const merged = { ...VM_SESSION_ENV_DEFAULTS, ...image.env, ...templateEnvironment, ...VM_SESSION_ENV_OVERRIDES };
  return exactEnvironment(merged, "VM session environment");
}

/** The session entry's exec request (VM-AG-7): uid and gid 1000, the project root, the session env. */
export function vmSessionExecRequest(
  template: Readonly<{ environment: Readonly<Record<string, string>>; workingDirectory: string }>,
  image: VmImageConfig,
  argv: readonly string[],
): ExecRequest {
  if (argv.length === 0) throw new Error("session argv is empty");
  return Object.freeze({
    argv: Object.freeze([...argv]),
    uid: SESSION_UID,
    gid: SESSION_GID,
    cwd: template.workingDirectory,
    env: Object.freeze(vmSessionEnvironment(template.environment, image)),
  });
}

// ---------------------------------------------------------------- guest CA

const PEM_CERTIFICATE = /^-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/=]{1,76}\r?\n)+-----END CERTIFICATE-----\r?\n?$/;

/**
 * The root exec that installs the project proxy CA in the guest, and its
 * stdin. Refuses anything but exactly one PEM certificate that is a CA; the
 * stdin is re-encoded from the parsed certificate, so no other byte of the
 * input (a key block, trailing text) can reach the guest.
 */
export function guestCaInstall(proxyCaPem: string): Readonly<{ request: ExecRequest; stdin: Buffer }> {
  if (/PRIVATE KEY/.test(proxyCaPem) || !PEM_CERTIFICATE.test(proxyCaPem.trim().concat("\n"))) {
    throw new CliError("refusing to install the proxy CA in the agent VM: it is not exactly one PEM certificate");
  }
  let cert: X509Certificate;
  try {
    cert = new X509Certificate(proxyCaPem);
  } catch {
    throw new CliError("refusing to install the proxy CA in the agent VM: the certificate does not parse");
  }
  if (!cert.ca) throw new CliError("refusing to install the proxy CA in the agent VM: the certificate is not a CA");
  const pem = cert.toString();
  return Object.freeze({
    request: Object.freeze({
      argv: Object.freeze([GUEST_BUSYBOX, "sh", GUEST_AGENT_INIT, "install-ca"]),
      uid: 0,
      gid: 0,
      cwd: "/",
      env: Object.freeze({ PATH: GUEST_RF_DIR }),
    }),
    stdin: Buffer.from(pem.endsWith("\n") ? pem : `${pem}\n`, "ascii"),
  });
}
