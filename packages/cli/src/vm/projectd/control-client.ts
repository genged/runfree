// The host side of the proxy VM's control channel (VM runtime spec D5,
// VM-PX-5, VM-PX-12, SEC-4, SEC-17; plan WP2.4).
//
//   projectd ── control stream 930 on the proxy rf.ctl mux ──▶ vm-entry's receiver (root)
//            ◀── one JSON line per request ───────────────────
//
// One request at a time, each on a fresh host-opened stream: write the line,
// read one reply line, close. A write path or read path off the allowlist is
// refused here before any stream is opened (the receiver refuses it again,
// before any filesystem call). Replies come from the proxy VM: each is parsed
// against the shape its op expects, with a size cap and a time limit, and
// anything else is an error. Error messages never carry request data, so a
// token never reaches a log through them (S11).

import type { Duplex } from "node:stream";

import {
  BOOT_ID_PATTERN,
  BUILD_LABEL_PATTERN,
  classifyVmControlRead,
  classifyVmControlWrite,
  CONTROL_GENERATION_PATTERN,
  isHostServicePortList,
  parseVmControlReply,
  serializeVmControlRequest,
  VM_CONTROL_MAX_LIST_ENTRIES,
  VM_CONTROL_MAX_READ_BYTES,
  VM_CONTROL_PROTOCOL_VERSION,
  VM_CONTROL_READ_NAME_PATTERN,
  type VmControlBinding,
  type VmControlErrorCode,
  type VmControlRequest,
} from "@runfree/runtime-contracts/vm-control";

/** Time for one ordinary request. */
export const CONTROL_REQUEST_TIMEOUT_MS = 15_000;
/** `start` waits for the server's privilege proof. */
export const CONTROL_START_TIMEOUT_MS = 60_000;
/** Longest reply line read: a `get` reply is at most 256 KiB in base64 plus framing. */
export const CONTROL_MAX_REPLY_BYTES = Math.ceil(VM_CONTROL_MAX_READ_BYTES / 3) * 4 + 4096;

const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export type ProxyHello = Readonly<{ build: string; bootId: string; started: boolean; controlGeneration: string | null }>;

/** A refusal from the receiver (its code), or a broken exchange (`transport`). */
export class ProxyControlError extends Error {
  readonly code: VmControlErrorCode | "transport" | "bad-reply" | "refused-locally";
  constructor(code: ProxyControlError["code"], message: string) {
    super(message);
    this.name = "ProxyControlError";
    this.code = code;
  }
}

/** Opens one host stream on the proxy rf.ctl mux to the control service; throws when the mux is not up. */
export type ControlStreamOpener = () => Duplex;

type Raw = Readonly<Record<string, unknown>>;

function exactKeys(value: Raw, keys: readonly string[]): boolean {
  const own = Object.keys(value);
  return own.length === keys.length && keys.every((k) => Object.hasOwn(value, k));
}

export class ProxyControlClient {
  readonly #open: ControlStreamOpener;
  readonly #timeoutMs: number;
  readonly #startTimeoutMs: number;
  #queue: Promise<unknown> = Promise.resolve();

  constructor(open: ControlStreamOpener, options: Readonly<{ timeoutMs?: number; startTimeoutMs?: number }> = {}) {
    this.#open = open;
    this.#timeoutMs = options.timeoutMs ?? CONTROL_REQUEST_TIMEOUT_MS;
    this.#startTimeoutMs = options.startTimeoutMs ?? CONTROL_START_TIMEOUT_MS;
  }

  async hello(): Promise<ProxyHello> {
    const r = await this.#request({ v: VM_CONTROL_PROTOCOL_VERSION, op: "hello" });
    const { v, build, bootId, started, controlGeneration } = r;
    if (!exactKeys(r, ["ok", "v", "build", "bootId", "started", "controlGeneration"]) || v !== VM_CONTROL_PROTOCOL_VERSION) {
      throw new ProxyControlError("bad-reply", "the proxy VM's hello reply has the wrong shape or protocol");
    }
    if (typeof build !== "string" || !BUILD_LABEL_PATTERN.test(build)) throw new ProxyControlError("bad-reply", "the proxy VM's build label is malformed");
    if (typeof bootId !== "string" || !BOOT_ID_PATTERN.test(bootId)) throw new ProxyControlError("bad-reply", "the proxy VM's boot id is malformed");
    if (typeof started !== "boolean") throw new ProxyControlError("bad-reply", "the proxy VM's hello has no start state");
    if (controlGeneration !== null && (typeof controlGeneration !== "string" || !CONTROL_GENERATION_PATTERN.test(controlGeneration))) {
      throw new ProxyControlError("bad-reply", "the proxy VM's control plane generation is malformed");
    }
    return Object.freeze({ build, bootId, started, controlGeneration });
  }

  /** Atomic write of an allowlisted path. A token write carries its binding (SEC-17). */
  async put(path: string, data: Buffer | string, bind?: VmControlBinding): Promise<void> {
    if (classifyVmControlWrite(path) === undefined) throw new ProxyControlError("refused-locally", `not on the control write allowlist: ${path.slice(0, 200)}`);
    const bytes = typeof data === "string" ? Buffer.from(data, "utf8") : data;
    this.#expectOk(await this.#request({ v: VM_CONTROL_PROTOCOL_VERSION, op: "put", path, data: bytes, ...(bind ? { bind } : {}) }));
  }

  /** Removes an allowlisted file; an absent file is not an error. */
  async remove(path: string, bind?: VmControlBinding): Promise<void> {
    const rule = classifyVmControlWrite(path);
    if (rule === undefined || !rule.deletable) throw new ProxyControlError("refused-locally", `not on the control delete allowlist: ${path.slice(0, 200)}`);
    this.#expectOk(await this.#request({ v: VM_CONTROL_PROTOCOL_VERSION, op: "delete", path, ...(bind ? { bind } : {}) }));
  }

  async list(dir: string): Promise<readonly string[]> {
    if (classifyVmControlRead(dir) === undefined) throw new ProxyControlError("refused-locally", `not on the control read allowlist: ${dir.slice(0, 200)}`);
    const r = await this.#request({ v: VM_CONTROL_PROTOCOL_VERSION, op: "list", dir });
    const names = r.names;
    if (!exactKeys(r, ["ok", "names"]) || !Array.isArray(names) || names.length > VM_CONTROL_MAX_LIST_ENTRIES) {
      throw new ProxyControlError("bad-reply", "the proxy VM's list reply has the wrong shape");
    }
    for (const name of names) {
      if (typeof name !== "string" || !VM_CONTROL_READ_NAME_PATTERN.test(name)) throw new ProxyControlError("bad-reply", "the proxy VM listed a malformed name");
    }
    return Object.freeze([...(names as string[])]);
  }

  /** A proxy-written file, or undefined when it does not exist. */
  async get(path: string): Promise<Buffer | undefined> {
    const read = classifyVmControlRead(path);
    if (read === undefined || read.names.length === 0) throw new ProxyControlError("refused-locally", `not on the control read allowlist: ${path.slice(0, 200)}`);
    let r: Raw;
    try {
      r = await this.#request({ v: VM_CONTROL_PROTOCOL_VERSION, op: "get", path });
    } catch (error) {
      if (error instanceof ProxyControlError && error.code === "not-found") return undefined;
      throw error;
    }
    const data = r.data;
    if (!exactKeys(r, ["ok", "data"]) || typeof data !== "string" || !BASE64.test(data)) throw new ProxyControlError("bad-reply", "the proxy VM's get reply has the wrong shape");
    const bytes = Buffer.from(data, "base64");
    if (bytes.length > VM_CONTROL_MAX_READ_BYTES) throw new ProxyControlError("bad-reply", "the proxy VM returned a file over the read limit");
    return bytes;
  }

  async start(projectId: string, writeApprovalHoldSeconds: number): Promise<void> {
    this.#expectOk(await this.#request({ v: VM_CONTROL_PROTOCOL_VERSION, op: "start", projectId, writeApprovalHoldSeconds }, this.#startTimeoutMs));
  }

  async hostsvc(ports: readonly number[]): Promise<void> {
    if (!isHostServicePortList(ports)) throw new ProxyControlError("refused-locally", "host-service ports must be strictly increasing integers 1-65535");
    this.#expectOk(await this.#request({ v: VM_CONTROL_PROTOCOL_VERSION, op: "hostsvc", ports }));
  }

  #expectOk(r: Raw): void {
    if (!exactKeys(r, ["ok"])) throw new ProxyControlError("bad-reply", "the proxy VM's reply has unexpected fields");
  }

  /** One request, after every earlier one settled. Resolves with an ok reply; a refusal throws its code. */
  #request(request: VmControlRequest, timeoutMs = this.#timeoutMs): Promise<Raw> {
    const run = this.#queue.then(() => this.#exchange(request, timeoutMs));
    this.#queue = run.catch(() => undefined);
    return run;
  }

  #exchange(request: VmControlRequest, timeoutMs: number): Promise<Raw> {
    const op = request.op;
    return new Promise<Raw>((resolve, reject) => {
      let stream: Duplex;
      try {
        stream = this.#open();
      } catch (error) {
        reject(new ProxyControlError("transport", `cannot open the proxy VM control stream for ${op}: ${error instanceof Error ? error.message : String(error)}`));
        return;
      }
      let chunks: Buffer[] = [];
      let size = 0;
      let done = false;
      const finish = (error: Error | undefined, reply?: Raw) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        chunks = [];
        stream.destroy();
        if (error !== undefined) reject(error);
        else resolve(reply as Raw);
      };
      const timer = setTimeout(() => finish(new ProxyControlError("transport", `the proxy VM did not answer ${op} within ${timeoutMs} ms`)), timeoutMs);
      stream.on("data", (chunk: Buffer) => {
        const nl = chunk.indexOf(0x0a);
        const part = nl < 0 ? chunk : chunk.subarray(0, nl);
        size += part.length;
        if (size > CONTROL_MAX_REPLY_BYTES) {
          finish(new ProxyControlError("bad-reply", `the proxy VM's reply to ${op} is over ${CONTROL_MAX_REPLY_BYTES} bytes`));
          return;
        }
        chunks.push(Buffer.from(part));
        if (nl < 0) return;
        const reply = parseVmControlReply(Buffer.concat(chunks).toString("utf8"));
        if (reply === undefined) {
          finish(new ProxyControlError("bad-reply", `the proxy VM sent a reply to ${op} that is not a control reply`));
          return;
        }
        if (!reply.ok) {
          finish(new ProxyControlError(reply.code, `the proxy VM refused ${op}: ${reply.code}: ${reply.message.slice(0, 300)}`));
          return;
        }
        finish(undefined, reply as unknown as Raw);
      });
      stream.on("error", (error: Error) => finish(new ProxyControlError("transport", `the proxy VM control stream for ${op} failed: ${error.message}`)));
      stream.on("close", () => finish(new ProxyControlError("transport", `the proxy VM control stream closed before a reply to ${op}`)));
      stream.on("end", () => finish(new ProxyControlError("transport", `the proxy VM control stream ended before a reply to ${op}`)));
      stream.write(serializeVmControlRequest(request));
    });
  }
}
