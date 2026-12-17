import { EventEmitter } from "node:events";
import { type Duplex, duplexPair, PassThrough } from "node:stream";

import { encodeExecFrame, type ExecFrame, ExecFrameDecoder } from "@runfree/runtime-contracts/vm-exec-frames";
import { afterEach, describe, expect, test, vi } from "vitest";

import {
  captureExec,
  EXEC_CAPTURE_MAX_BYTES,
  EXEC_LOST_EXIT_CODE,
  ExecCaptureError,
  type ExecRequest,
  type ExecSink,
  execExitCode,
  openExec,
  runAttachedExec,
  runPipedExec,
  startDetachedExec,
} from "./exec-client.ts";

const REQUEST: ExecRequest = { argv: ["sh", "-c", "true"], uid: 1000, gid: 1000, cwd: "/workspace", env: { PATH: "/usr/bin:/bin" } };

// The far end of a connected pair, playing the guest: it decodes what the
// host sends with the shared strict decoder and answers with real frames.
class FakeGuest {
  readonly frames: ExecFrame[] = [];
  readonly raw: Buffer[] = [];
  ended = false;
  readonly #decoder = new ExecFrameDecoder({ direction: "host-to-guest" });
  constructor(readonly end: Duplex) {
    end.on("data", (chunk: Buffer) => {
      this.raw.push(chunk);
      this.frames.push(...this.#decoder.push(chunk));
    });
    end.on("end", () => {
      this.ended = true;
    });
    end.on("error", () => {});
  }
  send(...frames: ExecFrame[]): void {
    for (const frame of frames) this.end.write(encodeExecFrame(frame));
  }
  sendRaw(bytes: Buffer): void {
    this.end.write(bytes);
  }
  types(): string {
    return this.frames.map((frame) => frame.type).join("");
  }
}

function connect(): { host: Duplex; guest: FakeGuest } {
  const [host, guestEnd] = duplexPair();
  return { host, guest: new FakeGuest(guestEnd) };
}

async function settle(): Promise<void> {
  for (let i = 0; i < 5; i += 1) await new Promise((resolve) => setImmediate(resolve));
}

class RecordingSink implements ExecSink {
  readonly chunks: Buffer[] = [];
  write(chunk: Buffer): boolean {
    this.chunks.push(chunk);
    return true;
  }
  text(): string {
    return Buffer.concat(this.chunks).toString("utf8");
  }
}

// A terminal that records every mode change, in order.
class FakeTerminalInput extends EventEmitter {
  readonly log: string[] = [];
  isTTY = true;
  failRawMode = false;
  setRawMode(mode: boolean): this {
    this.log.push(`raw=${mode}`);
    if (mode && this.failRawMode) throw new Error("setRawMode failed");
    return this;
  }
  pause(): this {
    this.log.push("pause");
    return this;
  }
  resume(): this {
    this.log.push("resume");
    return this;
  }
}

class FakeTerminalOutput extends EventEmitter {
  readonly sink = new RecordingSink();
  isTTY = true;
  rows = 30;
  columns = 100;
  throwOnWrite = false;
  write(chunk: Buffer): boolean {
    if (this.throwOnWrite) throw new Error("terminal write failed");
    return this.sink.write(chunk);
  }
}

function terminal(): { input: FakeTerminalInput; output: FakeTerminalOutput; restores: number[]; value: Parameters<typeof runAttachedExec>[2] } {
  const input = new FakeTerminalInput();
  const output = new FakeTerminalOutput();
  const restores: number[] = [];
  return { input, output, restores, value: { input, output, restore: () => restores.push(input.log.length) } };
}

afterEach(() => {
  vi.useRealTimers();
});

describe("openExec", () => {
  test("a transport handed over paused (projectd openStream) still delivers the guest's frames", async () => {
    const { host, guest } = connect();
    host.pause();
    const channel = openExec(host, REQUEST, { tty: false });
    guest.send({ type: "X", status: 4 });
    expect(await channel.exit).toEqual({ kind: "exited", status: 4 });
  });

  test("sends S first with the request, then stdin, resize, signal and end", async () => {
    const { host, guest } = connect();
    const channel = openExec(host, REQUEST, { tty: false });
    channel.writeStdin(Buffer.from("in"));
    channel.resize(40, 120);
    channel.signal(2);
    channel.endStdin();
    channel.endStdin();
    channel.writeStdin(Buffer.from("after end"));
    await settle();
    expect(guest.types()).toBe("SIWKE");
    expect(guest.frames[0]).toEqual({
      type: "S",
      start: { tty: false, rows: 24, cols: 80, uid: 1000, gid: 1000, cwd: "/workspace", env: [["PATH", "/usr/bin:/bin"]], argv: ["sh", "-c", "true"] },
    });
    guest.send({ type: "X", status: 0 });
    await expect(channel.exit).resolves.toEqual({ kind: "exited", status: 0 });
  });

  test.each([
    ["empty argv", { ...REQUEST, argv: [] }],
    ["NUL in an arg", { ...REQUEST, argv: ["sh", "a\0b"] }],
    ["relative cwd", { ...REQUEST, cwd: "tmp" }],
    ["'=' in an env name", { ...REQUEST, env: { "A=B": "x" } }],
    ["uid over u32", { ...REQUEST, uid: 2 ** 32 }],
  ])("refuses %s before writing anything", (_name, request) => {
    const host = new PassThrough();
    const write = vi.spyOn(host, "write");
    expect(() => openExec(host, request, { tty: false })).toThrow(/exec frame refused/u);
    expect(write).not.toHaveBeenCalled();
  });

  test("an out-of-range signal is refused before it is sent", async () => {
    const { host, guest } = connect();
    const channel = openExec(host, REQUEST, { tty: false });
    expect(() => channel.signal(0)).toThrow(/malformed/u);
    expect(() => channel.signal(65)).toThrow(/malformed/u);
    await settle();
    expect(guest.types()).toBe("S");
  });

  test("routes O and R to their sinks, pipe mode", async () => {
    const { host, guest } = connect();
    const stdout = new RecordingSink();
    const stderr = new RecordingSink();
    const channel = openExec(host, REQUEST, { tty: false, stdout, stderr });
    guest.send({ type: "O", data: Buffer.from("out") }, { type: "R", data: Buffer.from("err") }, { type: "X", status: 3 });
    await expect(channel.exit).resolves.toEqual({ kind: "exited", status: 3 });
    expect(stdout.text()).toBe("out");
    expect(stderr.text()).toBe("err");
  });

  test.each([
    ["unknown frame type", Buffer.from([0x5a, 0, 0, 0, 0])],
    ["oversize length", Buffer.from([0x4f, 0x00, 0x10, 0x00, 0x01])],
    ["malformed exit status", Buffer.from([0x58, 0, 0, 0, 3, 0, 0, 0])],
    ["a host frame type", encodeExecFrame({ type: "E" })],
  ])("drops the connection on %s and delivers nothing after it", async (_name, bad) => {
    const { host, guest } = connect();
    const stdout = new RecordingSink();
    const channel = openExec(host, REQUEST, { tty: false, stdout });
    guest.sendRaw(Buffer.concat([bad, encodeExecFrame({ type: "O", data: Buffer.from("late") }), encodeExecFrame({ type: "X", status: 0 })]));
    const outcome = await channel.exit;
    expect(outcome.kind).toBe("lost");
    expect(outcome.kind === "lost" && outcome.reason).toMatch(/^protocol error: /u);
    expect(stdout.chunks).toEqual([]);
    expect(host.destroyed).toBe(true);
    expect(execExitCode(outcome)).toBe(EXEC_LOST_EXIT_CODE);
  });

  test("an R frame in pty mode is a protocol error", async () => {
    const { host, guest } = connect();
    const channel = openExec(host, REQUEST, { tty: true });
    guest.send({ type: "R", data: Buffer.from("x") });
    await expect(channel.exit).resolves.toMatchObject({ kind: "lost", reason: expect.stringMatching(/unknown-type/u) });
  });

  test("a stream that ends inside a frame is truncated, not an exit", async () => {
    const { host, guest } = connect();
    const channel = openExec(host, REQUEST, { tty: false });
    guest.sendRaw(encodeExecFrame({ type: "X", status: 0 }).subarray(0, 7));
    guest.end.end();
    await expect(channel.exit).resolves.toMatchObject({ kind: "lost", reason: expect.stringMatching(/truncated/u) });
  });

  test("a connection that closes with no exit status is lost", async () => {
    const { host, guest } = connect();
    const channel = openExec(host, REQUEST, { tty: false });
    guest.end.end();
    await expect(channel.exit).resolves.toEqual({ kind: "lost", reason: "connection closed before the exit status" });
  });

  test("a transport error is lost", async () => {
    const { host } = connect();
    const channel = openExec(host, REQUEST, { tty: false });
    host.destroy(new Error("ECONNRESET"));
    await expect(channel.exit).resolves.toEqual({ kind: "lost", reason: "connection failed: ECONNRESET" });
  });

  test("after X the host ends its side, so the guest sees EOF", async () => {
    const { host, guest } = connect();
    const channel = openExec(host, REQUEST, { tty: false });
    guest.send({ type: "X", status: 0 });
    await channel.exit;
    await settle();
    expect(guest.ended).toBe(true);
  });

  test("a sink that needs drain pauses the connection until it drains", async () => {
    const { host, guest } = connect();
    const sink = new (class extends EventEmitter implements ExecSink {
      readonly chunks: Buffer[] = [];
      write(chunk: Buffer): boolean {
        this.chunks.push(chunk);
        return false;
      }
    })();
    const channel = openExec(host, REQUEST, { tty: false, stdout: sink });
    guest.send({ type: "O", data: Buffer.from("a") });
    await settle();
    expect(host.isPaused()).toBe(true);
    sink.emit("drain");
    expect(host.isPaused()).toBe(false);
    guest.send({ type: "X", status: 0 });
    await expect(channel.exit).resolves.toEqual({ kind: "exited", status: 0 });
  });
});

describe("execExitCode", () => {
  test.each([0, 1, 126, 127, 129, 130, 143, 255])("passes guest status %i through", (status) => {
    expect(execExitCode({ kind: "exited", status })).toBe(status);
  });

  test("a lost connection maps to 255", () => {
    expect(execExitCode({ kind: "lost", reason: "x" })).toBe(255);
  });

  test.each([126, 127, 130, 143])("status %i from the guest reaches the caller of a piped run", async (status) => {
    const { host, guest } = connect();
    const run = runPipedExec(host, REQUEST, { stdin: null, stdout: new RecordingSink(), stderr: new RecordingSink() });
    guest.send({ type: "X", status });
    await expect(run).resolves.toBe(status);
  });
});

describe("runAttachedExec", () => {
  test("raw mode on, size and keys forwarded, output shown, then raw mode off and the terminal restored", async () => {
    const { host, guest } = connect();
    const term = terminal();
    const run = runAttachedExec(host, REQUEST, term.value);
    await settle();
    expect(term.input.log).toEqual(["raw=true", "resume"]);
    term.input.emit("data", Buffer.from("\x03"));
    term.output.rows = 50;
    term.output.emit("resize");
    term.input.emit("end");
    guest.send({ type: "O", data: Buffer.from("prompt$ ") }, { type: "X", status: 130 });
    await expect(run).resolves.toBe(130);
    await settle();
    expect(guest.frames).toEqual([
      { type: "S", start: expect.objectContaining({ tty: true, rows: 30, cols: 100 }) },
      { type: "I", data: Buffer.from("\x03") },
      { type: "W", rows: 50, cols: 100 },
      { type: "E" },
    ]);
    expect(term.output.sink.text()).toBe("prompt$ ");
    expect(term.input.log).toEqual(["raw=true", "resume", "raw=false", "pause"]);
    expect(term.restores).toEqual([4]);
    // Listeners are gone: later input and resizes reach nobody.
    expect(term.input.listenerCount("data") + term.input.listenerCount("end") + term.output.listenerCount("resize")).toBe(0);
  });

  test("restores the terminal when the connection is lost", async () => {
    const { host } = connect();
    const term = terminal();
    const run = runAttachedExec(host, REQUEST, term.value);
    await settle();
    host.destroy(new Error("vsock backend died"));
    await expect(run).resolves.toBe(EXEC_LOST_EXIT_CODE);
    expect(term.input.log.slice(-2)).toEqual(["raw=false", "pause"]);
    expect(term.restores).toHaveLength(1);
  });

  test("restores the terminal on a guest protocol error", async () => {
    const { host, guest } = connect();
    const term = terminal();
    const run = runAttachedExec(host, REQUEST, term.value);
    guest.sendRaw(Buffer.from([0xff, 0, 0, 0, 0]));
    await expect(run).resolves.toBe(EXEC_LOST_EXIT_CODE);
    expect(term.input.log.slice(-2)).toEqual(["raw=false", "pause"]);
    expect(term.restores).toHaveLength(1);
  });

  test("restores the terminal when setRawMode throws, and hangs up the command", async () => {
    const { host, guest } = connect();
    const term = terminal();
    term.input.failRawMode = true;
    await expect(runAttachedExec(host, REQUEST, term.value)).rejects.toThrow("setRawMode failed");
    expect(term.input.log).toEqual(["raw=true", "raw=false", "pause"]);
    expect(term.restores).toHaveLength(1);
    await settle();
    expect(guest.ended).toBe(true);
  });

  test("restores the terminal when the started hook throws", async () => {
    const { host } = connect();
    const term = terminal();
    await expect(
      runAttachedExec(host, REQUEST, term.value, () => {
        throw new Error("hook failed");
      }),
    ).rejects.toThrow("hook failed");
    expect(term.input.log.slice(-2)).toEqual(["raw=false", "pause"]);
    expect(term.restores).toHaveLength(1);
  });

  test("still runs the stty restore when leaving raw mode throws", async () => {
    const { host, guest } = connect();
    const term = terminal();
    const original = term.input.setRawMode.bind(term.input);
    term.input.setRawMode = (mode: boolean) => {
      if (!mode) throw new Error("EIO");
      return original(mode);
    };
    const run = runAttachedExec(host, REQUEST, term.value);
    guest.send({ type: "X", status: 0 });
    await expect(run).resolves.toBe(0);
    expect(term.restores).toHaveLength(1);
  });

  test("restores the terminal and drops the connection when writing output throws", async () => {
    const { host, guest } = connect();
    const term = terminal();
    term.output.throwOnWrite = true;
    const run = runAttachedExec(host, REQUEST, term.value);
    guest.send({ type: "O", data: Buffer.from("x") }, { type: "O", data: Buffer.from("y") });
    await expect(run).resolves.toBe(EXEC_LOST_EXIT_CODE);
    expect(host.destroyed).toBe(true);
    expect(term.input.log.slice(-2)).toEqual(["raw=false", "pause"]);
    expect(term.restores).toHaveLength(1);
  });

  test.each([
    ["stdin", "input"],
    ["stdout", "output"],
  ] as const)("refuses a non-terminal %s before touching the terminal or the connection", async (_name, side) => {
    const host = new PassThrough();
    const write = vi.spyOn(host, "write");
    const term = terminal();
    term[side].isTTY = false;
    await expect(runAttachedExec(host, REQUEST, term.value)).rejects.toThrow(/needs a terminal/u);
    expect(write).not.toHaveBeenCalled();
    expect(term.input.log).toEqual([]);
    expect(term.restores).toEqual([]);
  });

  test("refuses an invalid request before raw mode", async () => {
    const host = new PassThrough();
    const write = vi.spyOn(host, "write");
    const term = terminal();
    await expect(runAttachedExec(host, { ...REQUEST, argv: [] }, term.value)).rejects.toThrow(/exec frame refused/u);
    expect(write).not.toHaveBeenCalled();
    expect(term.input.log).toEqual([]);
  });
});

describe("runPipedExec", () => {
  test("no stdin (a headless run's --stdin-file is read by the guest): E is sent at once", async () => {
    const { host, guest } = connect();
    const stdout = new RecordingSink();
    const stderr = new RecordingSink();
    const run = runPipedExec(host, REQUEST, { stdin: null, stdout, stderr });
    await settle();
    expect(guest.types()).toBe("SE");
    guest.send({ type: "O", data: Buffer.from("answer") }, { type: "R", data: Buffer.from("warn") }, { type: "X", status: 0 });
    await expect(run).resolves.toBe(0);
    expect(stdout.text()).toBe("answer");
    expect(stderr.text()).toBe("warn");
  });

  test("forwards host stdin, splitting into 1 MiB frames, then E", async () => {
    const { host, guest } = connect();
    const stdin = new PassThrough();
    const run = runPipedExec(host, REQUEST, { stdin, stdout: new RecordingSink(), stderr: new RecordingSink() });
    const big = Buffer.alloc(EXEC_CAPTURE_MAX_BYTES + 10, 0x61);
    stdin.end(big);
    await vi.waitFor(() => expect(guest.types().endsWith("E")).toBe(true));
    const sent = Buffer.concat(guest.frames.flatMap((frame) => (frame.type === "I" ? [frame.data] : [])));
    expect(sent.equals(big)).toBe(true);
    expect(guest.frames.filter((frame) => frame.type === "I").every((frame) => frame.type === "I" && frame.data.length <= EXEC_CAPTURE_MAX_BYTES)).toBe(true);
    guest.send({ type: "X", status: 0 });
    await expect(run).resolves.toBe(0);
    expect(stdin.listenerCount("data")).toBe(0);
  });

  test("a host stdin error hangs the command up", async () => {
    const { host, guest } = connect();
    const stdin = new PassThrough();
    const run = runPipedExec(host, REQUEST, { stdin, stdout: new RecordingSink(), stderr: new RecordingSink() });
    stdin.destroy(new Error("EIO"));
    await settle();
    expect(guest.ended).toBe(true);
    guest.send({ type: "X", status: 129 });
    await expect(run).resolves.toBe(129);
  });

  test("the started hook gets a channel that sends signal frames", async () => {
    const { host, guest } = connect();
    const run = runPipedExec(host, REQUEST, { stdin: null, stdout: new RecordingSink(), stderr: new RecordingSink() }, (channel) => channel.signal(15));
    await settle();
    expect(guest.frames.at(-1)).toEqual({ type: "K", signal: 15 });
    guest.send({ type: "X", status: 143 });
    await expect(run).resolves.toBe(143);
  });
});

describe("startDetachedExec", () => {
  test("sends no stdin, discards output, and stop sends SIGTERM then hangs up", async () => {
    const { host, guest } = connect();
    const detached = startDetachedExec(host, { ...REQUEST, argv: ["x11vnc", "-forever"] });
    guest.send({ type: "O", data: Buffer.from("noise") }, { type: "R", data: Buffer.from("noise") });
    await settle();
    expect(guest.types()).toBe("SE");
    detached.stop();
    await settle();
    expect(guest.types()).toBe("SEK");
    expect(guest.frames.at(-1)).toEqual({ type: "K", signal: 15 });
    expect(guest.ended).toBe(true);
    guest.send({ type: "X", status: 143 });
    await expect(detached.exit).resolves.toEqual({ kind: "exited", status: 143 });
  });
});

describe("captureExec", () => {
  test("returns status and output under the cap", async () => {
    const { host, guest } = connect();
    const capture = captureExec(host, REQUEST, { label: "running sessions", stdin: Buffer.from("q") });
    guest.send({ type: "O", data: Buffer.from('{"a":') }, { type: "O", data: Buffer.from("1}") }, { type: "R", data: Buffer.from("w") }, { type: "X", status: 0 });
    await expect(capture).resolves.toEqual({ status: 0, stdout: Buffer.from('{"a":1}'), stderr: Buffer.from("w") });
    expect(guest.types()).toBe("SIE");
  });

  test("returns a non-zero status for the caller to report", async () => {
    const { host, guest } = connect();
    const capture = captureExec(host, REQUEST, { label: "running sessions" });
    guest.send({ type: "R", data: Buffer.from("boom") }, { type: "X", status: 2 });
    await expect(capture).resolves.toEqual({ status: 2, stdout: Buffer.alloc(0), stderr: Buffer.from("boom") });
  });

  test("exactly the cap is accepted", async () => {
    const { host, guest } = connect();
    const capture = captureExec(host, REQUEST, { label: "x", maxBytes: 4 });
    guest.send({ type: "O", data: Buffer.from("ab") }, { type: "R", data: Buffer.from("cd") }, { type: "X", status: 0 });
    await expect(capture).resolves.toMatchObject({ status: 0 });
  });

  test("over the cap (stdout and stderr together): kills the command and reports could not inspect, with no output", async () => {
    const { host, guest } = connect();
    const capture = captureExec(host, REQUEST, { label: "running sessions", maxBytes: 4 });
    guest.send({ type: "O", data: Buffer.from("abc") }, { type: "R", data: Buffer.from("de") });
    const error = await capture.catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(ExecCaptureError);
    expect((error as Error).message).toBe("could not inspect running sessions: output exceeded 4 bytes");
    await settle();
    expect(guest.frames.at(-1)).toEqual({ type: "K", signal: 9 });
    expect(guest.ended).toBe(true);
    // A late exit status does not turn the refusal into a result.
    guest.send({ type: "X", status: 0 });
    await settle();
  });

  test("the default cap is 1 MiB", async () => {
    const { host, guest } = connect();
    const capture = captureExec(host, REQUEST, { label: "running sessions" });
    guest.send({ type: "O", data: Buffer.alloc(EXEC_CAPTURE_MAX_BYTES, 0x61) }, { type: "O", data: Buffer.from("!") });
    await expect(capture).rejects.toThrow(`could not inspect running sessions: output exceeded ${EXEC_CAPTURE_MAX_BYTES} bytes`);
  });

  test("past the time limit: kills the command and reports could not inspect", async () => {
    vi.useFakeTimers();
    const { host, guest } = connect();
    const capture = captureExec(host, REQUEST, { label: "running sessions", timeoutMs: 5_000 });
    const outcome = capture.catch((caught: unknown) => caught);
    guest.send({ type: "O", data: Buffer.from("partial") });
    await vi.advanceTimersByTimeAsync(4_999);
    expect(guest.types()).toBe("SE");
    await vi.advanceTimersByTimeAsync(1);
    const error = await outcome;
    expect(error).toBeInstanceOf(ExecCaptureError);
    expect((error as Error).message).toBe("could not inspect running sessions: no exit status within 5 s");
    await vi.advanceTimersByTimeAsync(0);
    expect(guest.frames.at(-1)).toEqual({ type: "K", signal: 9 });
    expect(guest.ended).toBe(true);
  });

  test("a guest that stops reading is torn down after the kill flush window", async () => {
    vi.useFakeTimers();
    const { host, guest } = connect();
    guest.end.pause();
    guest.end.removeAllListeners("data");
    const capture = captureExec(host, REQUEST, { label: "x", timeoutMs: 1_000 });
    const outcome = capture.catch(() => undefined);
    await vi.advanceTimersByTimeAsync(1_000);
    await outcome;
    expect(host.destroyed).toBe(false);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(host.destroyed).toBe(true);
  });

  test("no exit status: could not inspect", async () => {
    const { host, guest } = connect();
    const capture = captureExec(host, REQUEST, { label: "running sessions" });
    guest.send({ type: "O", data: Buffer.from("{}") });
    guest.end.end();
    await expect(capture).rejects.toThrow("could not inspect running sessions: connection closed before the exit status");
  });

  test("a protocol error: could not inspect", async () => {
    const { host, guest } = connect();
    const capture = captureExec(host, REQUEST, { label: "running sessions" });
    guest.sendRaw(Buffer.from([0x4f, 0xff, 0xff, 0xff, 0xff]));
    await expect(capture).rejects.toThrow(/^could not inspect running sessions: protocol error: .*oversize/u);
  });

  test.each([
    ["a cap over 1 MiB", { maxBytes: EXEC_CAPTURE_MAX_BYTES + 1 }],
    ["a negative cap", { maxBytes: -1 }],
    ["a zero time limit", { timeoutMs: 0 }],
    ["a time limit over 120 s", { timeoutMs: 120_001 }],
  ])("refuses %s before connecting anything", (_name, limits) => {
    const host = new PassThrough();
    const write = vi.spyOn(host, "write");
    expect(() => captureExec(host, REQUEST, { label: "x", ...limits })).toThrow(RangeError);
    expect(write).not.toHaveBeenCalled();
  });

  test("an invalid request rejects before anything is written", async () => {
    const host = new PassThrough();
    const write = vi.spyOn(host, "write");
    await expect(captureExec(host, { ...REQUEST, argv: [] }, { label: "x" })).rejects.toThrow(/exec frame refused/u);
    expect(write).not.toHaveBeenCalled();
  });
});
