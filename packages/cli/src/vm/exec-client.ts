// Host side of the VM exec channel (VM runtime spec §8, VM-EX-6): one client
// for interactive sessions (pty: raw mode, resize, terminal restore), headless
// runs (pipes; `--stdin-file` is the guest entry's own flag, so the host sends
// no stdin), detached commands, and capture of output the host parses.
//
// The client takes an already connected byte stream. It does not know or care
// whether that is a vsock backend socket, a virtio-serial multiplexer channel,
// or a test pair: the transport handshake belongs to the caller.
//
// The guest is untrusted. Frames from it go through the strict decoder, and a
// refused frame drops the connection (the guest then hangs up the command,
// VM-EX-3). Output the host parses is captured with a byte cap and a time
// limit (LIFE-12, review S14): over either, the command is killed and the
// caller gets the "could not inspect" error with no output at all, so a
// partial or flooded reply is never parsed.

import type { Duplex, Readable } from "node:stream";

import {
  EXEC_SIGNALS,
  encodeExecDataFrames,
  encodeExecFrame,
  ExecFrameDecoder,
  ExecFrameError,
  type ExecStart,
} from "@runfree/runtime-contracts/vm-exec-frames";

export const EXEC_CAPTURE_MAX_BYTES = 1024 * 1024;
/** LIFE-12: helpers other than deny probes stop at 120 s. */
export const EXEC_CAPTURE_DEFAULT_TIMEOUT_MS = 120_000;
/** The exit code when the connection ends without an exit status (as `ssh` reports a lost link). */
export const EXEC_LOST_EXIT_CODE = 255;
/** How long a kill waits for its K frame to flush before the connection is torn down. */
export const EXEC_KILL_FLUSH_MS = 1_000;

const DEFAULT_ROWS = 24;
const DEFAULT_COLS = 80;

/** What to run. `tty`, `rows` and `cols` are chosen by the mode. */
export type ExecRequest = Readonly<{
  argv: readonly string[];
  uid: number;
  gid: number;
  /** Absolute guest path. */
  cwd: string;
  env: Readonly<Record<string, string>>;
}>;

export type ExecOutcome = Readonly<{ kind: "exited"; status: number }> | Readonly<{ kind: "lost"; reason: string }>;

/** Where output goes. `false` from `write` pauses the connection until `drain`. */
export type ExecSink = {
  write(chunk: Buffer): boolean;
  once?(event: "drain", listener: () => void): unknown;
};

export type ExecChannel = {
  /** Settles once: the guest's X status, or why the connection ended without one. */
  readonly exit: Promise<ExecOutcome>;
  /** False when the caller should wait for the transport's `drain`. */
  writeStdin(data: Buffer): boolean;
  endStdin(): void;
  resize(rows: number, cols: number): void;
  /** Linux signal number, sent to the command's process group. */
  signal(signal: number): void;
  /** Ends the connection; the guest sends SIGHUP then SIGCONT, as a closed terminal does. */
  hangUp(): void;
  /** SIGKILL to the process group, then the connection is torn down. */
  kill(): void;
};

/** The process exit code for an outcome: the guest status as is (126, 127, 128 + signal, ...). */
export function execExitCode(outcome: ExecOutcome): number {
  return outcome.kind === "exited" ? outcome.status : EXEC_LOST_EXIT_CODE;
}

function startFrame(request: ExecRequest, tty: boolean, rows: number, cols: number): Buffer {
  const start: ExecStart = {
    tty,
    rows,
    cols,
    uid: request.uid,
    gid: request.gid,
    cwd: request.cwd,
    env: Object.entries(request.env),
    argv: request.argv,
  };
  return encodeExecFrame({ type: "S", start });
}

function clampDimension(value: number | undefined, fallback: number): number {
  if (value === undefined || !Number.isInteger(value) || value < 0) return fallback;
  return Math.min(value, 0xffff);
}

type OpenOptions = Readonly<{ tty: boolean; rows?: number; cols?: number; stdout?: ExecSink; stderr?: ExecSink }>;

/**
 * Starts one command on a connected transport. The request is validated and
 * encoded before the first byte is written: a refused request leaves the
 * transport untouched.
 */
export function openExec(transport: Duplex, request: ExecRequest, options: OpenOptions): ExecChannel {
  const start = startFrame(request, options.tty, clampDimension(options.rows, DEFAULT_ROWS), clampDimension(options.cols, DEFAULT_COLS));
  const decoder = new ExecFrameDecoder({ direction: "guest-to-host", stderr: !options.tty });
  let settled = false;
  let stdinEnded = false;
  let settle: (outcome: ExecOutcome) => void = () => {};
  const exit = new Promise<ExecOutcome>((resolve) => {
    settle = resolve;
  });

  const finish = (outcome: ExecOutcome): void => {
    if (settled) return;
    settled = true;
    transport.off("data", onData);
    transport.off("end", onEnd);
    transport.off("close", onClose);
    // Drain and discard anything later, so the stream can reach its end and close.
    transport.resume();
    settle(outcome);
  };

  // A sink that throws (a closed terminal) ends the command like a lost connection.
  const deliver = (sink: ExecSink | undefined, chunk: Buffer): void => {
    if (sink === undefined) return;
    let ready: boolean;
    try {
      ready = sink.write(chunk);
    } catch (error) {
      finish({ kind: "lost", reason: `output failed: ${error instanceof Error ? error.message : String(error)}` });
      transport.destroy();
      return;
    }
    if (ready || sink.once === undefined) return;
    transport.pause();
    sink.once("drain", () => {
      if (!settled) transport.resume();
    });
  };

  function onData(chunk: Buffer): void {
    let frames: ReturnType<ExecFrameDecoder["push"]>;
    try {
      frames = decoder.push(chunk);
    } catch (error) {
      finish({ kind: "lost", reason: protocolReason(error) });
      transport.destroy();
      return;
    }
    for (const frame of frames) {
      if (settled) return;
      if (frame.type === "O") deliver(options.stdout, frame.data);
      else if (frame.type === "R") deliver(options.stderr, frame.data);
      else if (frame.type === "X") {
        finish({ kind: "exited", status: frame.status });
        transport.end();
      }
    }
  }
  function onEnd(): void {
    try {
      decoder.end();
      finish({ kind: "lost", reason: "connection closed before the exit status" });
    } catch (error) {
      finish({ kind: "lost", reason: protocolReason(error) });
    }
    transport.destroy();
  }
  function onClose(): void {
    finish({ kind: "lost", reason: "connection closed before the exit status" });
  }
  // Kept for the transport's lifetime: a late error must never surface as an
  // unhandled event once the outcome is known.
  transport.on("error", (error: Error) => finish({ kind: "lost", reason: `connection failed: ${error.message}` }));
  transport.on("data", onData);
  transport.on("end", onEnd);
  transport.on("close", onClose);
  // A transport handed over paused (a projectd openStream socket) flows from here.
  transport.resume();
  transport.write(start);

  const send = (frame: Buffer): boolean => (settled || transport.writableEnded ? true : transport.write(frame));

  return {
    exit,
    writeStdin(data) {
      if (stdinEnded) return true;
      let ready = true;
      for (const frame of encodeExecDataFrames("I", data)) ready = send(frame);
      return ready;
    },
    endStdin() {
      if (stdinEnded) return;
      stdinEnded = true;
      send(encodeExecFrame({ type: "E" }));
    },
    resize(rows, cols) {
      send(encodeExecFrame({ type: "W", rows: clampDimension(rows, DEFAULT_ROWS), cols: clampDimension(cols, DEFAULT_COLS) }));
    },
    signal(signal) {
      send(encodeExecFrame({ type: "K", signal }));
    },
    hangUp() {
      if (!transport.writableEnded) transport.end();
    },
    kill() {
      send(encodeExecFrame({ type: "K", signal: EXEC_SIGNALS.SIGKILL }));
      finish({ kind: "lost", reason: "killed by the host" });
      if (!transport.writableEnded) transport.end();
      // A guest that stops reading must not keep the connection open.
      const timer = setTimeout(() => transport.destroy(), EXEC_KILL_FLUSH_MS);
      timer.unref?.();
      transport.once("close", () => clearTimeout(timer));
    },
  };
}

function protocolReason(error: unknown): string {
  return error instanceof ExecFrameError ? `protocol error: ${error.message}` : `protocol error: ${String(error)}`;
}

// ---------------------------------------------------------------- pty mode

export type ExecTerminalInput = {
  readonly isTTY?: boolean;
  setRawMode(mode: boolean): unknown;
  on(event: "data", listener: (chunk: Buffer) => void): unknown;
  on(event: "end", listener: () => void): unknown;
  off(event: "data", listener: (chunk: Buffer) => void): unknown;
  off(event: "end", listener: () => void): unknown;
  pause(): unknown;
  resume(): unknown;
};

export type ExecTerminalOutput = ExecSink & {
  readonly isTTY?: boolean;
  readonly rows?: number;
  readonly columns?: number;
  on(event: "resize", listener: () => void): unknown;
  off(event: "resize", listener: () => void): unknown;
};

export type ExecTerminal = Readonly<{
  input: ExecTerminalInput;
  output: ExecTerminalOutput;
  /** Restores the saved terminal mode (`stty`), run on every exit path after raw mode is left. */
  restore?: () => void;
}>;

/**
 * Attaches the local terminal to a command on a guest pty and resolves to its
 * exit code. Ctrl-C reaches the guest as a byte through the pty, as with
 * `docker exec -it`. Raw mode is left and the terminal restored on every
 * path out, thrown errors included.
 */
export async function runAttachedExec(
  transport: Duplex,
  request: ExecRequest,
  terminal: ExecTerminal,
  onStarted?: (channel: ExecChannel) => void,
): Promise<number> {
  const { input, output } = terminal;
  if (input.isTTY !== true || output.isTTY !== true) throw new Error("an attached exec needs a terminal on stdin and stdout");
  const channel = openExec(transport, request, { tty: true, rows: output.rows, cols: output.columns, stdout: output });
  const onInput = forwardInput(channel, transport, input);
  const onEnd = (): void => channel.endStdin();
  const onResize = (): void => channel.resize(output.rows ?? DEFAULT_ROWS, output.columns ?? DEFAULT_COLS);
  try {
    input.setRawMode(true);
    output.on("resize", onResize);
    input.on("data", onInput);
    input.on("end", onEnd);
    input.resume();
    onStarted?.(channel);
    return execExitCode(await channel.exit);
  } catch (error) {
    channel.hangUp();
    throw error;
  } finally {
    output.off("resize", onResize);
    input.off("data", onInput);
    input.off("end", onEnd);
    restoreTerminal(terminal);
  }
}

function restoreTerminal(terminal: ExecTerminal): void {
  // Each step runs even when an earlier one throws.
  try {
    terminal.input.setRawMode(false);
  } catch {
    // The stty restore below still runs.
  }
  try {
    terminal.input.pause();
  } catch {
    // Same.
  }
  terminal.restore?.();
}

type Pausable = { pause(): unknown; resume(): unknown };

// Host input to I frames with backpressure: a full transport pauses the source.
function forwardInput(channel: ExecChannel, transport: Duplex, source: Pausable): (chunk: Buffer) => void {
  let waiting = false;
  return (chunk) => {
    if (channel.writeStdin(chunk) || waiting) return;
    waiting = true;
    source.pause();
    transport.once("drain", () => {
      waiting = false;
      source.resume();
    });
  };
}

// ---------------------------------------------------------------- pipe mode

export type PipedExecIo = Readonly<{
  /** Host stdin to forward, or null for none (E is sent at once; a headless run's prompt is read by the guest entry). */
  stdin: Readable | null;
  stdout: ExecSink;
  stderr: ExecSink;
}>;

/** Runs a command with separate stdout and stderr and resolves to its exit code. */
export async function runPipedExec(
  transport: Duplex,
  request: ExecRequest,
  io: PipedExecIo,
  onStarted?: (channel: ExecChannel) => void,
): Promise<number> {
  const channel = openExec(transport, request, { tty: false, stdout: io.stdout, stderr: io.stderr });
  const { stdin } = io;
  if (stdin === null) {
    channel.endStdin();
    onStarted?.(channel);
    return execExitCode(await channel.exit);
  }
  const onInput = forwardInput(channel, transport, stdin);
  const onEnd = (): void => channel.endStdin();
  const onError = (): void => channel.hangUp();
  stdin.on("data", onInput);
  stdin.on("end", onEnd);
  stdin.on("error", onError);
  try {
    onStarted?.(channel);
    return execExitCode(await channel.exit);
  } finally {
    stdin.off("data", onInput);
    stdin.off("end", onEnd);
    stdin.off("error", onError);
  }
}

// ---------------------------------------------------------------- detached

export type DetachedExec = Readonly<{
  exit: Promise<ExecOutcome>;
  /** SIGTERM to the process group, then hang up. */
  stop(): void;
}>;

/**
 * Starts a long-running helper (`x11vnc`) with no stdin and discarded output.
 * The connection stays open for the helper's life: closing it hangs the
 * helper up (VM-EX-3), so the owner keeps the handle and calls `stop`.
 */
export function startDetachedExec(transport: Duplex, request: ExecRequest): DetachedExec {
  const channel = openExec(transport, request, { tty: false });
  channel.endStdin();
  return {
    exit: channel.exit,
    stop() {
      channel.signal(EXEC_SIGNALS.SIGTERM);
      channel.hangUp();
    },
  };
}

// ---------------------------------------------------------------- capture

export class ExecCaptureError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ExecCaptureError";
  }
}

export type CaptureOptions = Readonly<{
  /** What was being inspected, for the error: "could not inspect <label>: ...". */
  label: string;
  /** Combined stdout and stderr cap. Default and maximum 1 MiB. */
  maxBytes?: number;
  timeoutMs?: number;
  stdin?: Buffer;
}>;

export type CapturedExec = Readonly<{ status: number; stdout: Buffer; stderr: Buffer }>;

/**
 * Runs a command whose output the host parses. Over the byte cap or the time
 * limit, or with no exit status, the command is killed and this rejects with
 * `ExecCaptureError` ("could not inspect <label>: ..."); no output is returned
 * then, so nothing partial is parsed. A non-zero status is returned for the
 * caller to report, as today's `docker exec` callers do.
 */
export function captureExec(transport: Duplex, request: ExecRequest, options: CaptureOptions): Promise<CapturedExec> {
  const maxBytes = options.maxBytes ?? EXEC_CAPTURE_MAX_BYTES;
  const timeoutMs = options.timeoutMs ?? EXEC_CAPTURE_DEFAULT_TIMEOUT_MS;
  if (!Number.isInteger(maxBytes) || maxBytes < 0 || maxBytes > EXEC_CAPTURE_MAX_BYTES) {
    throw new RangeError(`capture byte cap must be 0..${EXEC_CAPTURE_MAX_BYTES}`);
  }
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > EXEC_CAPTURE_DEFAULT_TIMEOUT_MS) {
    throw new RangeError(`capture time limit must be 1..${EXEC_CAPTURE_DEFAULT_TIMEOUT_MS} ms`);
  }
  const stdout: Buffer[] = [];
  const stderr: Buffer[] = [];
  let total = 0;
  let failure: string | undefined;
  let channel: ExecChannel | undefined;
  let rejectCapture: (error: ExecCaptureError) => void = () => {};
  const fail = (reason: string): void => {
    if (failure !== undefined) return;
    failure = reason;
    stdout.length = 0;
    stderr.length = 0;
    channel?.kill();
    rejectCapture(new ExecCaptureError(`could not inspect ${options.label}: ${reason}`));
  };
  const collect = (into: Buffer[]): ExecSink => ({
    write(chunk) {
      if (failure !== undefined) return true;
      total += chunk.length;
      if (total > maxBytes) fail(`output exceeded ${maxBytes} bytes`);
      else into.push(chunk);
      return true;
    },
  });
  return new Promise<CapturedExec>((resolve, reject) => {
    rejectCapture = reject;
    const opened = openExec(transport, request, { tty: false, stdout: collect(stdout), stderr: collect(stderr) });
    channel = opened;
    const timer = setTimeout(() => fail(`no exit status within ${timeoutMs / 1000} s`), timeoutMs);
    if (options.stdin !== undefined) opened.writeStdin(options.stdin);
    opened.endStdin();
    void opened.exit.then((outcome) => {
      clearTimeout(timer);
      if (failure !== undefined) return;
      if (outcome.kind === "lost") {
        fail(outcome.reason);
        return;
      }
      resolve({ status: outcome.status, stdout: Buffer.concat(stdout), stderr: Buffer.concat(stderr) });
    });
  });
}
