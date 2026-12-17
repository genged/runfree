// Exec channel frame codec (VM runtime spec §8, host side).
//
// One command per connection, framed both ways as
// `[type: 1 byte][length: u32 big-endian][payload]`, payload at most 1 MiB.
//
//   host -> guest: S start (first frame only), I stdin, E end of stdin,
//                  W resize (rows u16 BE, cols u16 BE), K signal (u8)
//   guest -> host: O stdout, R stderr (pipe mode only), X exit status
//                  (i32 BE: exit code, or 128 + signal); X is the last frame
//
// The guest side (`vsockbridge exec`, Rust) is untrusted from the host's view
// and vice versa, so the decoder refuses before it buffers: an unknown type
// byte fails on that byte, an oversize length fails on the fifth header byte,
// before any payload is held. Every payload shape is exact (no defaults, no
// duplicates, canonical decimals) so the TypeScript and Rust sides accept the
// same bytes. `fixtures/vm-exec-frames.json` holds the shared vectors both
// test suites decode.
//
// The codec knows nothing of the transport: vsock, a virtio-serial
// multiplexer, or a test pair all carry the same bytes.

export const EXEC_FRAME_HEADER_BYTES = 5;
export const EXEC_FRAME_MAX_PAYLOAD_BYTES = 1024 * 1024;

/** Linux signal numbers: the guest is always Linux, whatever the host is. */
export const EXEC_SIGNALS = Object.freeze({ SIGHUP: 1, SIGINT: 2, SIGKILL: 9, SIGTERM: 15, SIGCONT: 18 });
export const EXEC_SIGNAL_MIN = 1;
export const EXEC_SIGNAL_MAX = 64;

/** Which way a byte stream flows; each direction has its own frame types. */
export type ExecFrameDirection = "host-to-guest" | "guest-to-host";

export type ExecStart = Readonly<{
  tty: boolean;
  rows: number;
  cols: number;
  uid: number;
  gid: number;
  /** Absolute guest path. */
  cwd: string;
  /** Ordered `[name, value]` pairs; the guest passes them as the whole envp. */
  env: ReadonlyArray<readonly [string, string]>;
  /** At least one entry; the first names the command. */
  argv: readonly string[];
}>;

export type ExecFrame =
  | Readonly<{ type: "S"; start: ExecStart }>
  | Readonly<{ type: "I"; data: Buffer }>
  | Readonly<{ type: "E" }>
  | Readonly<{ type: "W"; rows: number; cols: number }>
  | Readonly<{ type: "K"; signal: number }>
  | Readonly<{ type: "O"; data: Buffer }>
  | Readonly<{ type: "R"; data: Buffer }>
  | Readonly<{ type: "X"; status: number }>;

export type ExecFrameType = ExecFrame["type"];

/**
 * Why a stream was refused. `oversize`: length over 1 MiB. `unknown-type`: a
 * type byte that this direction (or mode) never carries. `malformed`: a
 * payload of the wrong shape. `order`: S not first, a second S, or anything
 * after X. `truncated`: the stream ended inside a frame.
 */
export type ExecFrameErrorCode = "oversize" | "unknown-type" | "malformed" | "order" | "truncated";

export class ExecFrameError extends Error {
  readonly code: ExecFrameErrorCode;
  constructor(code: ExecFrameErrorCode, message: string) {
    super(`exec frame refused (${code}): ${message}`);
    this.name = "ExecFrameError";
    this.code = code;
  }
}

const HOST_TO_GUEST_TYPES: ReadonlySet<string> = new Set(["S", "I", "E", "W", "K"]);
const GUEST_TO_HOST_TYPES: ReadonlySet<string> = new Set(["O", "R", "X"]);

const U16_MAX = 0xffff;
const U32_MAX = 0xffff_ffff;
const EXIT_STATUS_MAX = 255;
// Canonical decimal: no sign, no leading zero, no spaces; ten digits covers u32.
const DECIMAL_RE = /^(0|[1-9][0-9]{0,9})$/u;
const START_SINGLE_KEYS = ["tty", "rows", "cols", "uid", "gid", "cwd"] as const;
type StartSingleKey = (typeof START_SINGLE_KEYS)[number];

function isSingleKey(key: string): key is StartSingleKey {
  return (START_SINGLE_KEYS as readonly string[]).includes(key);
}

function isInteger(value: unknown, max: number): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= max;
}

// ---------------------------------------------------------------- encoding

function frameBytes(type: ExecFrameType, payload: Buffer): Buffer {
  if (payload.length > EXEC_FRAME_MAX_PAYLOAD_BYTES) {
    throw new ExecFrameError("oversize", `${type} payload is ${payload.length} bytes, limit ${EXEC_FRAME_MAX_PAYLOAD_BYTES}`);
  }
  const header = Buffer.alloc(EXEC_FRAME_HEADER_BYTES);
  header[0] = type.charCodeAt(0);
  header.writeUInt32BE(payload.length, 1);
  return Buffer.concat([header, payload]);
}

function fieldBytes(field: string, what: string): Buffer {
  if (field.includes("\0")) throw new ExecFrameError("malformed", `${what} contains a NUL byte`);
  return Buffer.from(field, "utf8");
}

/** The S payload: fixed key order, then env, then argv. Throws on any value the guest would refuse. */
export function encodeExecStartPayload(start: ExecStart): Buffer {
  if (typeof start.tty !== "boolean") throw new ExecFrameError("malformed", "tty must be a boolean");
  for (const key of ["rows", "cols"] as const) {
    if (!isInteger(start[key], U16_MAX)) throw new ExecFrameError("malformed", `${key} must be an integer 0..${U16_MAX}`);
  }
  for (const key of ["uid", "gid"] as const) {
    if (!isInteger(start[key], U32_MAX)) throw new ExecFrameError("malformed", `${key} must be an integer 0..${U32_MAX}`);
  }
  if (typeof start.cwd !== "string" || !start.cwd.startsWith("/")) throw new ExecFrameError("malformed", "cwd must be an absolute path");
  if (start.argv.length === 0) throw new ExecFrameError("malformed", "argv is empty");
  if (start.argv[0] === "") throw new ExecFrameError("malformed", "argv[0] is empty");
  const fields: Buffer[] = [
    fieldBytes(`tty=${start.tty ? 1 : 0}`, "tty"),
    fieldBytes(`rows=${start.rows}`, "rows"),
    fieldBytes(`cols=${start.cols}`, "cols"),
    fieldBytes(`uid=${start.uid}`, "uid"),
    fieldBytes(`gid=${start.gid}`, "gid"),
    fieldBytes(`cwd=${start.cwd}`, "cwd"),
  ];
  for (const [name, value] of start.env) {
    if (name === "" || name.includes("=")) throw new ExecFrameError("malformed", `env name ${JSON.stringify(name)} is empty or contains '='`);
    fields.push(fieldBytes(`env=${name}=${value}`, `env ${name}`));
  }
  for (const [index, arg] of start.argv.entries()) fields.push(fieldBytes(`arg=${arg}`, `argv[${index}]`));
  const parts: Buffer[] = [];
  for (const [index, field] of fields.entries()) {
    if (index > 0) parts.push(Buffer.from([0]));
    parts.push(field);
  }
  return Buffer.concat(parts);
}

/** Encodes one frame. Data frames over 1 MiB throw; use `encodeExecDataFrames` to split. */
export function encodeExecFrame(frame: ExecFrame): Buffer {
  switch (frame.type) {
    case "S":
      return frameBytes("S", encodeExecStartPayload(frame.start));
    case "I":
    case "O":
    case "R":
      return frameBytes(frame.type, frame.data);
    case "E":
      return frameBytes("E", Buffer.alloc(0));
    case "W": {
      if (!isInteger(frame.rows, U16_MAX) || !isInteger(frame.cols, U16_MAX)) {
        throw new ExecFrameError("malformed", `W rows and cols must be integers 0..${U16_MAX}`);
      }
      const payload = Buffer.alloc(4);
      payload.writeUInt16BE(frame.rows, 0);
      payload.writeUInt16BE(frame.cols, 2);
      return frameBytes("W", payload);
    }
    case "K": {
      if (!isInteger(frame.signal, EXEC_SIGNAL_MAX) || frame.signal < EXEC_SIGNAL_MIN) {
        throw new ExecFrameError("malformed", `K signal must be ${EXEC_SIGNAL_MIN}..${EXEC_SIGNAL_MAX}`);
      }
      return frameBytes("K", Buffer.from([frame.signal]));
    }
    case "X": {
      if (!isInteger(frame.status, EXIT_STATUS_MAX)) throw new ExecFrameError("malformed", `X status must be 0..${EXIT_STATUS_MAX}`);
      const payload = Buffer.alloc(4);
      payload.writeInt32BE(frame.status, 0);
      return frameBytes("X", payload);
    }
  }
}

/** Splits a byte run into data frames of at most 1 MiB each (none for an empty run). */
export function encodeExecDataFrames(type: "I" | "O" | "R", data: Buffer): Buffer[] {
  const frames: Buffer[] = [];
  for (let offset = 0; offset < data.length; offset += EXEC_FRAME_MAX_PAYLOAD_BYTES) {
    frames.push(frameBytes(type, data.subarray(offset, offset + EXEC_FRAME_MAX_PAYLOAD_BYTES)));
  }
  return frames;
}

// ---------------------------------------------------------------- decoding

function parseDecimal(value: string, max: number, key: string): number {
  if (!DECIMAL_RE.test(value)) throw new ExecFrameError("malformed", `S ${key} is not a canonical decimal`);
  const parsed = Number(value);
  if (parsed > max) throw new ExecFrameError("malformed", `S ${key} is over ${max}`);
  return parsed;
}

/** Strict S payload parse: every single key exactly once, at least one arg, no empty field. */
export function decodeExecStartPayload(payload: Buffer): ExecStart {
  const singles = new Map<StartSingleKey, string>();
  const env: Array<readonly [string, string]> = [];
  const argv: string[] = [];
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let fieldStart = 0;
  for (let index = 0; index <= payload.length; index += 1) {
    if (index < payload.length && payload[index] !== 0) continue;
    const raw = payload.subarray(fieldStart, index);
    fieldStart = index + 1;
    if (raw.length === 0) throw new ExecFrameError("malformed", "S has an empty field");
    let field: string;
    try {
      field = decoder.decode(raw);
    } catch {
      throw new ExecFrameError("malformed", "S field is not UTF-8");
    }
    const eq = field.indexOf("=");
    if (eq <= 0) throw new ExecFrameError("malformed", "S field has no key");
    const key = field.slice(0, eq);
    const value = field.slice(eq + 1);
    if (key === "env") {
      const nameEnd = value.indexOf("=");
      if (nameEnd <= 0) throw new ExecFrameError("malformed", "S env entry is not NAME=VALUE");
      env.push([value.slice(0, nameEnd), value.slice(nameEnd + 1)]);
    } else if (key === "arg") {
      argv.push(value);
    } else if (isSingleKey(key)) {
      if (singles.has(key)) throw new ExecFrameError("malformed", `S repeats ${key}`);
      singles.set(key, value);
    } else {
      throw new ExecFrameError("malformed", "S has an unknown key");
    }
  }
  for (const key of START_SINGLE_KEYS) {
    if (!singles.has(key)) throw new ExecFrameError("malformed", `S lacks ${key}`);
  }
  const tty = singles.get("tty");
  if (tty !== "0" && tty !== "1") throw new ExecFrameError("malformed", "S tty is not 0 or 1");
  const cwd = singles.get("cwd") ?? "";
  if (!cwd.startsWith("/")) throw new ExecFrameError("malformed", "S cwd is not absolute");
  if (argv.length === 0) throw new ExecFrameError("malformed", "S has no arg");
  if (argv[0] === "") throw new ExecFrameError("malformed", "S arg 0 is empty");
  return {
    tty: tty === "1",
    rows: parseDecimal(singles.get("rows") ?? "", U16_MAX, "rows"),
    cols: parseDecimal(singles.get("cols") ?? "", U16_MAX, "cols"),
    uid: parseDecimal(singles.get("uid") ?? "", U32_MAX, "uid"),
    gid: parseDecimal(singles.get("gid") ?? "", U32_MAX, "gid"),
    cwd,
    env,
    argv,
  };
}

function decodePayload(type: ExecFrameType, payload: Buffer): ExecFrame {
  switch (type) {
    case "S":
      return { type, start: decodeExecStartPayload(payload) };
    case "I":
    case "O":
    case "R":
      return { type, data: payload };
    case "E":
      if (payload.length !== 0) throw new ExecFrameError("malformed", "E carries a payload");
      return { type };
    case "W":
      if (payload.length !== 4) throw new ExecFrameError("malformed", "W payload is not 4 bytes");
      return { type, rows: payload.readUInt16BE(0), cols: payload.readUInt16BE(2) };
    case "K": {
      if (payload.length !== 1) throw new ExecFrameError("malformed", "K payload is not 1 byte");
      const signal = payload[0];
      if (signal < EXEC_SIGNAL_MIN || signal > EXEC_SIGNAL_MAX) throw new ExecFrameError("malformed", `K signal ${signal} is out of range`);
      return { type, signal };
    }
    case "X": {
      if (payload.length !== 4) throw new ExecFrameError("malformed", "X payload is not 4 bytes");
      const status = payload.readInt32BE(0);
      if (status < 0 || status > EXIT_STATUS_MAX) throw new ExecFrameError("malformed", `X status ${status} is out of range`);
      return { type, status };
    }
  }
}

export type ExecFrameDecoderOptions = Readonly<{
  direction: ExecFrameDirection;
  /** guest-to-host only: whether R (stderr) frames may appear; false in pty mode. Default true. */
  stderr?: boolean;
}>;

/**
 * Incremental decoder for one direction of one exec connection. `push`
 * returns the frames completed by a chunk, or throws `ExecFrameError`; after
 * a throw the decoder stays failed and the caller closes the connection.
 * Buffered bytes never exceed one header plus one 1 MiB payload.
 */
export class ExecFrameDecoder {
  readonly #types: ReadonlySet<string>;
  readonly #direction: ExecFrameDirection;
  readonly #stderr: boolean;
  #chunks: Buffer[] = [];
  #buffered = 0;
  #header: { type: ExecFrameType; length: number } | undefined;
  #headerBytes = Buffer.alloc(EXEC_FRAME_HEADER_BYTES);
  #headerFill = 0;
  #frames = 0;
  #finished = false;
  #failure: ExecFrameError | undefined;

  constructor(options: ExecFrameDecoderOptions) {
    this.#direction = options.direction;
    this.#types = options.direction === "host-to-guest" ? HOST_TO_GUEST_TYPES : GUEST_TO_HOST_TYPES;
    this.#stderr = options.stderr ?? true;
  }

  /** True once the last frame (X) of a guest-to-host stream was decoded. */
  get finished(): boolean {
    return this.#finished;
  }

  push(chunk: Buffer): ExecFrame[] {
    if (this.#failure) throw this.#failure;
    try {
      return this.#push(chunk);
    } catch (error) {
      if (error instanceof ExecFrameError) this.#failure = error;
      throw error;
    }
  }

  /** The peer ended the stream: throws if it ended inside a frame. */
  end(): void {
    if (this.#failure) throw this.#failure;
    if (this.#headerFill > 0 || this.#header !== undefined) {
      this.#failure = new ExecFrameError("truncated", "stream ended inside a frame");
      throw this.#failure;
    }
  }

  #push(chunk: Buffer): ExecFrame[] {
    const out: ExecFrame[] = [];
    let offset = 0;
    while (offset < chunk.length) {
      if (this.#finished) throw new ExecFrameError("order", "bytes after X");
      if (this.#header === undefined) {
        const byte = chunk[offset];
        if (this.#headerFill === 0) this.#checkType(byte);
        this.#headerBytes[this.#headerFill] = byte;
        this.#headerFill += 1;
        offset += 1;
        if (this.#headerFill < EXEC_FRAME_HEADER_BYTES) continue;
        const length = this.#headerBytes.readUInt32BE(1);
        if (length > EXEC_FRAME_MAX_PAYLOAD_BYTES) {
          throw new ExecFrameError("oversize", `length ${length} is over ${EXEC_FRAME_MAX_PAYLOAD_BYTES}`);
        }
        this.#header = { type: String.fromCharCode(this.#headerBytes[0]) as ExecFrameType, length };
        this.#headerFill = 0;
      } else {
        const take = Math.min(this.#header.length - this.#buffered, chunk.length - offset);
        if (take > 0) {
          this.#chunks.push(chunk.subarray(offset, offset + take));
          this.#buffered += take;
          offset += take;
        }
      }
      if (this.#header !== undefined && this.#buffered === this.#header.length) out.push(this.#complete(this.#header.type));
    }
    return out;
  }

  // Called on the first header byte, before anything is buffered.
  #checkType(byte: number): void {
    const type = String.fromCharCode(byte);
    if (!this.#types.has(type) || (type === "R" && !this.#stderr)) {
      throw new ExecFrameError("unknown-type", `type byte 0x${byte.toString(16).padStart(2, "0")} on a ${this.#direction} stream`);
    }
    if (this.#direction === "host-to-guest") {
      if (this.#frames === 0 && type !== "S") throw new ExecFrameError("order", "first frame is not S");
      if (this.#frames > 0 && type === "S") throw new ExecFrameError("order", "second S");
    }
  }

  #complete(type: ExecFrameType): ExecFrame {
    const payload = this.#chunks.length === 1 ? this.#chunks[0] : Buffer.concat(this.#chunks, this.#buffered);
    // Copy out of the caller's chunk so a later reuse of it cannot change a delivered frame.
    const frame = decodePayload(type, Buffer.from(payload));
    this.#chunks = [];
    this.#buffered = 0;
    this.#header = undefined;
    this.#frames += 1;
    if (frame.type === "X") this.#finished = true;
    return frame;
  }
}

/** Decodes a complete byte run (tests and vectors). Throws on any refusal, including truncation. */
export function decodeExecFrames(bytes: Buffer, options: ExecFrameDecoderOptions): ExecFrame[] {
  const decoder = new ExecFrameDecoder(options);
  const frames = decoder.push(bytes);
  decoder.end();
  return frames;
}
