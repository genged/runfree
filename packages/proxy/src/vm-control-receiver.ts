// The proxy VM's control receiver (VM runtime spec D5, VM-PX-5, VM-PX-6,
// SEC-4, SEC-17; plan WP2.1). Runs inside `vm-entry`, as root, and is the
// only writer of host authority into the proxy VM: the CA, the effective
// control generation, tokens, session files, approval decisions and the
// audit, verbose and host-service markers. In the Docker runtime the same
// writes are root `docker exec` calls.
//
// Order of checks for every request, each before the next step:
//   1. line size and JSON shape            (vm-control.ts, no fs)
//   2. path on the allowlist               (vm-control.ts, no fs)  SEC-4
//   3. binding: boot id and generation     (in memory, no fs)      SEC-17
//   4. state rules: CA only before start, the active generation's files
//      are immutable                       (in memory, no fs)
//   5. every folder on the path is a real folder, the last one owned by
//      the expected user                   (lstat only)
//   6. the write: temp file O_EXCL|O_NOFOLLOW, fchown, fchmod, rename
//
// The filesystem is a port, so tests prove steps 1-4 refuse with no call.
import fs from "node:fs";
import crypto from "node:crypto";
import net from "node:net";
import path from "node:path";

import {
  CONTROL_GENERATION_PATTERN,
  PROXY_VM_PATHS,
  VM_CONTROL_MAX_LINE_BYTES,
  VM_CONTROL_MAX_LIST_ENTRIES,
  VM_CONTROL_MAX_READ_BYTES,
  VM_CONTROL_PROTOCOL_VERSION,
  VM_CONTROL_READ_NAME_PATTERN,
  classifyVmControlRead,
  classifyVmControlWrite,
  generationOfPayloadPath,
  parseVmControlRequest,
  vmControlError,
  type DeleteRequest,
  type GetRequest,
  type HostsvcRequest,
  type ListRequest,
  type PutRequest,
  type StartRequest,
  type VmControlBinding,
  type VmControlReply,
  type WriteOwner,
  type WriteRule,
} from "@runfree/runtime-contracts/vm-control";

export type ControlStat = Readonly<{
  isDirectory: boolean;
  isFile: boolean;
  isSymbolicLink: boolean;
  uid: number;
  /** Permission bits (mode & 0o7777). */
  mode: number;
  nlink: number;
  size: number;
}>;

/** Every filesystem call the receiver makes. Paths are absolute VM paths. */
export type ControlFs = {
  /** undefined when the path does not exist. */
  lstat(target: string): ControlStat | undefined;
  mkdir(target: string, mode: number): void;
  chown(target: string, uid: number, gid: number): void;
  chmod(target: string, mode: number): void;
  /** O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW. */
  openExclusive(target: string, mode: number): number;
  write(fd: number, data: Buffer): void;
  fchown(fd: number, uid: number, gid: number): void;
  fchmod(fd: number, mode: number): void;
  close(fd: number): void;
  rename(from: string, to: string): void;
  unlink(target: string): void;
  rmdir(target: string): void;
  readdir(target: string): string[];
  /** O_RDONLY|O_NOFOLLOW|O_NONBLOCK, then fstat; reads at most `max + 1` bytes. */
  readRegular(target: string, max: number): { stat: ControlStat; data: Buffer };
};

export type ControlIds = Readonly<{ root: number; proxy: number }>;

export type ReceiverDeps = Readonly<{
  fs: ControlFs;
  ids: ControlIds;
  bootId: string;
  /** The proxy binary's build label, computed on first use. */
  buildLabel: () => string;
  /**
   * Loads the effective generation the current `active.json` selects, with
   * the server's own loader, and returns its control generation. Throws when
   * the generation is incomplete or inconsistent.
   */
  loadEffectiveGeneration: () => string;
  /** Starts the request proxy and resolves once its privilege proof passed. */
  startServer: (request: StartRequest) => Promise<void>;
  /**
   * Sets the bridge's host-service listeners to exactly these ports and
   * resolves once the bridge has them (`hostsvc`). No filesystem call.
   */
  setHostServices: (ports: readonly number[]) => Promise<void>;
  /**
   * The receiver can no longer vouch for its state (a failed rollback):
   * vm-entry powers the VM off and the host restarts it.
   */
  fatal: (reason: string) => void;
  /** Random suffix for temp names. */
  randomName?: () => string;
}>;

export type ControlReceiver = {
  /** Handles one request line (newline excluded). Never throws. */
  handle(line: string): Promise<VmControlReply>;
  readonly state: Readonly<{ started: boolean; controlGeneration: string | undefined }>;
};

const TEMP_PREFIX = ".rf-put-";

class Refusal extends Error {
  constructor(readonly reply: VmControlReply) {
    super(reply.ok ? "ok" : reply.message);
  }
}

function refuse(code: Parameters<typeof vmControlError>[0], message: string): never {
  throw new Refusal(vmControlError(code, message));
}

function ownerId(ids: ControlIds, owner: WriteOwner): number {
  return owner === "root" ? ids.root : ids.proxy;
}

export function createControlReceiver(deps: ReceiverDeps): ControlReceiver {
  const { fs: cfs, ids } = deps;
  const randomName = deps.randomName ?? (() => crypto.randomBytes(12).toString("hex"));
  const state = { started: false, controlGeneration: undefined as string | undefined };

  const checkBinding = (rule: WriteRule, bind: VmControlBinding | undefined, op: "put" | "delete"): void => {
    // A delete never widens authority, so a revoke is never refused (CRED-4).
    if (!rule.bound || (op === "delete" && bind === undefined)) return;
    if (bind === undefined) refuse("binding-required", "a token write needs the proxy boot id and control generation it was checked against");
    if (bind.bootId !== deps.bootId) refuse("binding-stale", "the proxy VM restarted since the host checked it");
    if (state.controlGeneration === undefined || bind.controlGeneration !== state.controlGeneration) {
      refuse("binding-stale", "the effective control generation changed since the host checked it");
    }
  };

  // Every folder from `/` down to the target's parent must be a real folder
  // (no link), writable by its owner only, owned by root, except the parent,
  // which must be owned by `parentOwner`.
  const checkFolders = (target: string, parentOwner: WriteOwner): void => {
    const parent = path.posix.dirname(target);
    let current = "";
    for (const part of parent.split("/").slice(1)) {
      current = `${current}/${part}`;
      const stat = cfs.lstat(current);
      if (stat === undefined) refuse("not-found", `folder ${current} does not exist`);
      if (stat.isSymbolicLink || !stat.isDirectory) refuse("path-refused", `${current} is not a folder`);
      if ((stat.mode & 0o022) !== 0) refuse("path-refused", `${current} is writable by others`);
      const owner = current === parent ? ownerId(ids, parentOwner) : ids.root;
      if (stat.uid !== owner) refuse("path-refused", `${current} has the wrong owner`);
    }
  };

  const writeAtomically = (target: string, data: Buffer, rule: WriteRule): void => {
    const temporary = path.posix.join(path.posix.dirname(target), `${TEMP_PREFIX}${randomName()}`);
    const fd = cfs.openExclusive(temporary, rule.mode);
    let renamed = false;
    try {
      try {
        const uid = ownerId(ids, rule.owner);
        cfs.fchown(fd, uid, uid);
        cfs.fchmod(fd, rule.mode);
        cfs.write(fd, data);
      } finally {
        cfs.close(fd);
      }
      cfs.rename(temporary, target);
      renamed = true;
    } finally {
      if (!renamed) {
        try {
          cfs.unlink(temporary);
        } catch {
          // The temp file is gone already; nothing else to undo.
        }
      }
    }
  };

  const ensureGenerationFolder = (target: string): void => {
    const folder = path.posix.dirname(target);
    const existing = cfs.lstat(folder);
    if (existing !== undefined) return;
    // Its parent (`generations/`) is checked by checkFolders on the folder itself.
    checkFolders(folder, "root");
    cfs.mkdir(folder, 0o755);
    cfs.chown(folder, ids.root, ids.root);
    cfs.chmod(folder, 0o755);
  };

  const activeGenerationOf = (data: Buffer): string => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(data.toString("utf8")) as unknown;
    } catch {
      return refuse("bad-request", "active.json is not JSON");
    }
    const generation = parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>).controlGeneration
      : undefined;
    if (typeof generation !== "string" || !CONTROL_GENERATION_PATTERN.test(generation)) {
      return refuse("bad-request", "active.json names no control generation");
    }
    return generation;
  };

  const put = (request: PutRequest): VmControlReply => {
    const rule = classifyVmControlWrite(request.path);
    if (rule === undefined) return refuse("path-refused", "path is not on the write allowlist");
    checkBinding(rule, request.bind, "put");
    if (rule.kind === "ca" && state.started) refuse("already-started", "the CA is fixed once the proxy started");
    const payloadGeneration = rule.kind === "generation-payload" ? generationOfPayloadPath(request.path) : undefined;
    if (payloadGeneration !== undefined && payloadGeneration === state.controlGeneration) {
      refuse("generation-active", "the active generation's files are immutable");
    }
    const nextGeneration = rule.kind === "active" ? activeGenerationOf(request.data) : undefined;

    if (rule.kind === "generation-payload") ensureGenerationFolder(request.path);
    checkFolders(request.path, rule.parentOwner);
    if (rule.kind !== "active") {
      writeAtomically(request.path, request.data, rule);
      return { ok: true };
    }

    // active.json last (payloads first): the selection must name a complete
    // generation, or it is put back as it was. So the active.json in place
    // always selects a generation the server can load, and `start` and the
    // token binding read one consistent generation.
    const previous = readPrevious(request.path);
    writeAtomically(request.path, request.data, rule);
    let loaded: string | undefined;
    let failure = "";
    try {
      loaded = deps.loadEffectiveGeneration();
    } catch (error) {
      failure = error instanceof Error ? error.message : String(error);
    }
    if (loaded !== nextGeneration) {
      try {
        if (previous === undefined) cfs.unlink(request.path);
        else writeAtomically(request.path, previous, rule);
      } catch (error) {
        // The selection on disk and the receiver's state now disagree.
        deps.fatal(`active.json could not be put back: ${error instanceof Error ? error.message : String(error)}`);
        throw error;
      }
      refuse("generation-incomplete", `active.json was put back: ${failure || "it names another generation"}`.slice(0, 300));
    }
    state.controlGeneration = loaded;
    return { ok: true };
  };

  const readPrevious = (target: string): Buffer | undefined => {
    if (cfs.lstat(target) === undefined) return undefined;
    const { stat, data } = cfs.readRegular(target, VM_CONTROL_MAX_READ_BYTES * 4);
    if (!stat.isFile || stat.nlink !== 1) refuse("io-error", "the current active.json is not a regular file");
    return data;
  };

  const remove = (request: DeleteRequest): VmControlReply => {
    const rule = classifyVmControlWrite(request.path);
    if (rule === undefined || !rule.deletable) return refuse("path-refused", "path is not on the delete allowlist");
    checkBinding(rule, request.bind, "delete");
    const payloadGeneration = rule.kind === "generation-payload" ? generationOfPayloadPath(request.path) : undefined;
    if (payloadGeneration !== undefined && payloadGeneration === state.controlGeneration) {
      refuse("generation-active", "the active generation's files are immutable");
    }
    if (rule.kind === "generation-payload" && cfs.lstat(path.posix.dirname(request.path)) === undefined) return { ok: true };
    checkFolders(request.path, rule.parentOwner);
    const existing = cfs.lstat(request.path);
    if (existing === undefined) return { ok: true };
    if (existing.isDirectory) refuse("path-refused", "path is a folder");
    cfs.unlink(request.path);
    if (rule.kind === "generation-payload") {
      const folder = path.posix.dirname(request.path);
      if (cfs.readdir(folder).length === 0) cfs.rmdir(folder);
    }
    return { ok: true };
  };

  const checkReadFolders = (root: string, names: readonly string[], includeLast: boolean): string => {
    let current = root;
    const folders = includeLast ? names : names.slice(0, -1);
    for (const name of ["", ...folders]) {
      current = name === "" ? current : `${current}/${name}`;
      const stat = cfs.lstat(current);
      if (stat === undefined) refuse("not-found", `${current} does not exist`);
      if (stat.isSymbolicLink || !stat.isDirectory) refuse("path-refused", `${current} is not a folder`);
    }
    return current;
  };

  const list = (request: ListRequest): VmControlReply => {
    const read = classifyVmControlRead(request.dir);
    if (read === undefined) return refuse("path-refused", "folder is not on the read allowlist");
    const folder = checkReadFolders(read.root, read.names, true);
    // Names in proxy-owned folders are server-chosen: only plain names go to the host.
    const names = cfs.readdir(folder).filter((name) => VM_CONTROL_READ_NAME_PATTERN.test(name)).sort();
    if (names.length > VM_CONTROL_MAX_LIST_ENTRIES) refuse("too-large", "folder has too many entries");
    return { ok: true, names };
  };

  const get = (request: GetRequest): VmControlReply => {
    const read = classifyVmControlRead(request.path);
    if (read === undefined || read.names.length === 0) return refuse("path-refused", "path is not on the read allowlist");
    checkReadFolders(read.root, read.names, false);
    if (cfs.lstat(request.path) === undefined) refuse("not-found", "file does not exist");
    const { stat, data } = cfs.readRegular(request.path, VM_CONTROL_MAX_READ_BYTES);
    if (!stat.isFile || stat.nlink !== 1) refuse("path-refused", "not a regular single-link file");
    if (data.length > VM_CONTROL_MAX_READ_BYTES) refuse("too-large", "file is too large");
    return { ok: true, data: data.toString("base64") };
  };

  const start = async (request: StartRequest): Promise<VmControlReply> => {
    if (state.started) refuse("already-started", "the request proxy is already started");
    // Review F13: never let the proxy mint its own CA, and never start it
    // without the whole effective generation (VM-PX-5).
    for (const file of [PROXY_VM_PATHS.caCert, PROXY_VM_PATHS.caKey]) {
      const stat = cfs.lstat(file);
      if (stat === undefined || !stat.isFile || stat.isSymbolicLink || stat.nlink !== 1 || stat.uid !== ids.proxy) {
        refuse("not-ready", `${file} is missing or not a proxy-owned regular file`);
      }
    }
    if (state.controlGeneration === undefined) refuse("not-ready", "no effective control generation is active");
    let loaded: string;
    try {
      loaded = deps.loadEffectiveGeneration();
    } catch (error) {
      return refuse("not-ready", `the effective generation does not load: ${error instanceof Error ? error.message : String(error)}`.slice(0, 300));
    }
    if (loaded !== state.controlGeneration) refuse("not-ready", "the effective generation changed");
    // One attempt per boot: a failed start kills the server and the VM.
    state.started = true;
    await deps.startServer(request);
    return { ok: true };
  };

  const hostsvc = async (request: HostsvcRequest): Promise<VmControlReply> => {
    try {
      await deps.setHostServices(request.ports);
    } catch (error) {
      return refuse("io-error", `the bridge did not take the host-service ports: ${error instanceof Error ? error.message : String(error)}`.slice(0, 300));
    }
    return { ok: true };
  };

  const dispatch = async (line: string): Promise<VmControlReply> => {
    const request = parseVmControlRequest(line);
    if ("ok" in request) return request;
    switch (request.op) {
      case "hello":
        return {
          ok: true,
          v: VM_CONTROL_PROTOCOL_VERSION,
          build: deps.buildLabel(),
          bootId: deps.bootId,
          started: state.started,
          controlGeneration: state.controlGeneration ?? null,
        };
      case "put":
        return put(request);
      case "delete":
        return remove(request);
      case "list":
        return list(request);
      case "get":
        return get(request);
      case "start":
        return await start(request);
      case "hostsvc":
        return await hostsvc(request);
    }
  };

  return {
    state,
    async handle(line) {
      try {
        return await dispatch(line);
      } catch (error) {
        if (error instanceof Refusal) return error.reply;
        return vmControlError("io-error", (error instanceof Error ? error.message : String(error)).slice(0, 300));
      }
    },
  };
}

function toControlStat(stat: fs.Stats): ControlStat {
  return {
    isDirectory: stat.isDirectory(),
    isFile: stat.isFile(),
    isSymbolicLink: stat.isSymbolicLink(),
    uid: stat.uid,
    mode: stat.mode & 0o7777,
    nlink: stat.nlink,
    size: stat.size,
  };
}

/**
 * The real filesystem. `prefix` maps VM paths under another folder; only
 * tests set it.
 */
export function nodeControlFs(prefix = ""): ControlFs {
  const at = (target: string): string => `${prefix}${target}`;
  const { O_WRONLY, O_CREAT, O_EXCL, O_NOFOLLOW, O_RDONLY, O_NONBLOCK } = fs.constants;
  return {
    lstat(target) {
      try {
        return toControlStat(fs.lstatSync(at(target)));
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
        throw error;
      }
    },
    mkdir: (target, mode) => fs.mkdirSync(at(target), { mode }),
    chown: (target, uid, gid) => fs.chownSync(at(target), uid, gid),
    chmod: (target, mode) => fs.chmodSync(at(target), mode),
    openExclusive: (target, mode) => fs.openSync(at(target), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode),
    write(fd, data) {
      let offset = 0;
      while (offset < data.length) offset += fs.writeSync(fd, data, offset);
    },
    fchown: (fd, uid, gid) => fs.fchownSync(fd, uid, gid),
    fchmod: (fd, mode) => fs.fchmodSync(fd, mode),
    close: (fd) => fs.closeSync(fd),
    rename: (from, to) => fs.renameSync(at(from), at(to)),
    unlink: (target) => fs.unlinkSync(at(target)),
    rmdir: (target) => fs.rmdirSync(at(target)),
    readdir: (target) => fs.readdirSync(at(target)),
    readRegular(target, max) {
      const fd = fs.openSync(at(target), O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
      try {
        const stat = toControlStat(fs.fstatSync(fd));
        if (!stat.isFile) return { stat, data: Buffer.alloc(0) };
        const buffer = Buffer.alloc(Math.min(stat.size, max) + 1);
        let length = 0;
        while (length < buffer.length) {
          const read = fs.readSync(fd, buffer, length, buffer.length - length, null);
          if (read === 0) break;
          length += read;
        }
        return { stat, data: buffer.subarray(0, length) };
      } finally {
        fs.closeSync(fd);
      }
    },
  };
}

/** Most control connections served at once. Only the host opens them. */
export const CONTROL_MAX_CONNECTIONS = 8;

/**
 * Serves the receiver on a unix socket: JSON lines, one request at a time
 * across all connections (the socket is paused while a request runs), and a
 * line longer than the limit ends the connection, since the stream cannot be
 * resynchronized.
 */
export function serveControlReceiver(receiver: ControlReceiver, socketPath: string, log: (line: string) => void): Promise<net.Server> {
  let queue: Promise<void> = Promise.resolve();
  let connections = 0;
  const server = net.createServer((connection) => {
    connection.on("error", () => {});
    if (connections >= CONTROL_MAX_CONNECTIONS) {
      connection.destroy();
      return;
    }
    connections += 1;
    connection.once("close", () => {
      connections -= 1;
    });
    let pending: Buffer[] = [];
    let pendingBytes = 0;
    const lines: Buffer[] = [];
    let busy = false;
    const drain = (): void => {
      if (busy) return;
      const next = lines.shift();
      if (next === undefined) {
        connection.resume();
        return;
      }
      busy = true;
      connection.pause();
      queue = queue.then(async () => {
        const reply = await receiver.handle(next.toString("utf8"));
        if (!connection.destroyed) connection.write(`${JSON.stringify(reply)}\n`);
      }).finally(() => {
        busy = false;
        drain();
      });
    };
    connection.on("data", (chunk: Buffer) => {
      let rest = chunk;
      for (let index = rest.indexOf(0x0a); index >= 0; index = rest.indexOf(0x0a)) {
        pending.push(rest.subarray(0, index));
        lines.push(Buffer.concat(pending));
        pending = [];
        pendingBytes = 0;
        rest = rest.subarray(index + 1);
      }
      pending.push(rest);
      pendingBytes += rest.length;
      if (pendingBytes > VM_CONTROL_MAX_LINE_BYTES || lines.some((line) => line.length > VM_CONTROL_MAX_LINE_BYTES)) {
        connection.end(`${JSON.stringify(vmControlError("too-large", "request line is too long"))}\n`);
        connection.destroy();
        lines.length = 0;
        return;
      }
      drain();
    });
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(socketPath, () => {
      server.off("error", reject);
      server.on("error", (error) => log(`control receiver error: ${error.message}`));
      resolve(server);
    });
  });
}
