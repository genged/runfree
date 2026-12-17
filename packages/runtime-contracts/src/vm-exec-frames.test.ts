import fs from "node:fs";

import { describe, expect, test } from "vitest";

import {
  decodeExecFrames,
  EXEC_FRAME_MAX_PAYLOAD_BYTES,
  encodeExecDataFrames,
  encodeExecFrame,
  type ExecFrame,
  ExecFrameDecoder,
  type ExecFrameDirection,
  ExecFrameError,
  type ExecFrameErrorCode,
  type ExecStart,
} from "./vm-exec-frames.ts";

type VectorFrame =
  | { type: "S"; start: { tty: boolean; rows: number; cols: number; uid: number; gid: number; cwd: string; env: [string, string][]; argv: string[] } }
  | { type: "I" | "O" | "R"; hex: string }
  | { type: "E" }
  | { type: "W"; rows: number; cols: number }
  | { type: "K"; signal: number }
  | { type: "X"; status: number };

type Vectors = {
  maxPayloadBytes: number;
  valid: { name: string; direction: ExecFrameDirection; stderr?: boolean; canonical?: boolean; hex: string; frames: VectorFrame[] }[];
  invalid: { name: string; direction: ExecFrameDirection; stderr?: boolean; hex: string; error: ExecFrameErrorCode }[];
};

const vectors = JSON.parse(fs.readFileSync(new URL("../fixtures/vm-exec-frames.json", import.meta.url), "utf8")) as Vectors;

function fromVector(frame: VectorFrame): ExecFrame {
  if ("hex" in frame) return { type: frame.type, data: Buffer.from(frame.hex, "hex") } as ExecFrame;
  return frame;
}

function refusal(run: () => unknown): ExecFrameError {
  try {
    run();
  } catch (error) {
    if (error instanceof ExecFrameError) return error;
    throw error;
  }
  throw new Error("expected an ExecFrameError");
}

const START: ExecStart = { tty: false, rows: 24, cols: 80, uid: 1000, gid: 1000, cwd: "/workspace", env: [], argv: ["true"] };

describe("shared exec frame vectors", () => {
  test("pin the 1 MiB payload limit", () => {
    expect(vectors.maxPayloadBytes).toBe(EXEC_FRAME_MAX_PAYLOAD_BYTES);
    expect(EXEC_FRAME_MAX_PAYLOAD_BYTES).toBe(1024 * 1024);
  });

  test.each(vectors.valid.map((vector) => [vector.name, vector] as const))("valid: %s decodes, and encodes back", (_name, vector) => {
    const bytes = Buffer.from(vector.hex, "hex");
    const expected = vector.frames.map(fromVector);
    expect(decodeExecFrames(bytes, { direction: vector.direction, stderr: vector.stderr })).toEqual(expected);
    // Byte by byte: chunk boundaries never change the result.
    const decoder = new ExecFrameDecoder({ direction: vector.direction, stderr: vector.stderr });
    const split = [...bytes].flatMap((byte) => decoder.push(Buffer.from([byte])));
    decoder.end();
    expect(split).toEqual(expected);
    if (vector.canonical !== false) expect(Buffer.concat(expected.map(encodeExecFrame)).toString("hex")).toBe(vector.hex);
  });

  test.each(vectors.invalid.map((vector) => [vector.name, vector] as const))("invalid: %s is refused", (_name, vector) => {
    const error = refusal(() => decodeExecFrames(Buffer.from(vector.hex, "hex"), { direction: vector.direction, stderr: vector.stderr }));
    expect(error.code).toBe(vector.error);
  });

  test("cover every refusal code", () => {
    expect(new Set(vectors.invalid.map((vector) => vector.error))).toEqual(new Set(["oversize", "unknown-type", "malformed", "order", "truncated"]));
  });
});

describe("ExecFrameDecoder refuses before it buffers", () => {
  test("an unknown type fails on its first byte", () => {
    const decoder = new ExecFrameDecoder({ direction: "guest-to-host" });
    expect(refusal(() => decoder.push(Buffer.from([0x5a]))).code).toBe("unknown-type");
  });

  test("a host stream whose first byte is not S fails on that byte", () => {
    const decoder = new ExecFrameDecoder({ direction: "host-to-guest" });
    expect(refusal(() => decoder.push(Buffer.from("I"))).code).toBe("order");
  });

  test("an oversize length fails on the fifth header byte, with no payload sent", () => {
    const decoder = new ExecFrameDecoder({ direction: "guest-to-host" });
    expect(decoder.push(Buffer.from([0x4f, 0x00, 0x10, 0x00]))).toEqual([]);
    expect(refusal(() => decoder.push(Buffer.from([0x01]))).code).toBe("oversize");
  });

  test("exactly 1 MiB is accepted", () => {
    const payload = Buffer.alloc(EXEC_FRAME_MAX_PAYLOAD_BYTES, 0x61);
    const frames = decodeExecFrames(encodeExecFrame({ type: "O", data: payload }), { direction: "guest-to-host" });
    expect(frames).toEqual([{ type: "O", data: payload }]);
  });

  test("frames before a bad one are delivered; the bad one and everything after are not", () => {
    const decoder = new ExecFrameDecoder({ direction: "guest-to-host" });
    const good = encodeExecFrame({ type: "O", data: Buffer.from("ok") });
    expect(decoder.push(good)).toEqual([{ type: "O", data: Buffer.from("ok") }]);
    expect(refusal(() => decoder.push(Buffer.concat([Buffer.from("Q"), good]))).code).toBe("unknown-type");
    // Stays failed: a later valid chunk is refused too.
    expect(refusal(() => decoder.push(good)).code).toBe("unknown-type");
    expect(refusal(() => decoder.end()).code).toBe("unknown-type");
  });

  test("nothing may follow X, not even within the same chunk", () => {
    const decoder = new ExecFrameDecoder({ direction: "guest-to-host" });
    const bytes = Buffer.concat([encodeExecFrame({ type: "X", status: 0 }), Buffer.from([0x4f])]);
    expect(refusal(() => decoder.push(bytes)).code).toBe("order");
  });

  test("a delivered payload is a copy, not a view of the caller's chunk", () => {
    const decoder = new ExecFrameDecoder({ direction: "guest-to-host" });
    const chunk = encodeExecFrame({ type: "O", data: Buffer.from("abc") });
    const [frame] = decoder.push(chunk);
    chunk.fill(0);
    expect(frame).toEqual({ type: "O", data: Buffer.from("abc") });
  });
});

describe("encodeExecFrame refuses what the guest would refuse", () => {
  test.each([
    ["empty argv", { ...START, argv: [] }],
    ["empty argv[0]", { ...START, argv: [""] }],
    ["NUL in an arg", { ...START, argv: ["sh", "a\0b"] }],
    ["NUL in an env value", { ...START, env: [["A", "x\0y"]] as const }],
    ["'=' in an env name", { ...START, env: [["A=B", "x"]] as const }],
    ["empty env name", { ...START, env: [["", "x"]] as const }],
    ["relative cwd", { ...START, cwd: "workspace" }],
    ["NUL in cwd", { ...START, cwd: "/a\0b" }],
    ["rows over u16", { ...START, rows: 65536 }],
    ["fractional cols", { ...START, cols: 1.5 }],
    ["negative uid", { ...START, uid: -1 }],
    ["gid over u32", { ...START, gid: 2 ** 32 }],
  ] as const)("S with %s", (_name, start) => {
    expect(refusal(() => encodeExecFrame({ type: "S", start: start as ExecStart })).code).toBe("malformed");
  });

  test("an S payload over 1 MiB", () => {
    const start = { ...START, argv: ["sh", "x".repeat(EXEC_FRAME_MAX_PAYLOAD_BYTES)] };
    expect(refusal(() => encodeExecFrame({ type: "S", start })).code).toBe("oversize");
  });

  test.each([0, 65, 1.5])("K signal %s", (signal) => {
    expect(refusal(() => encodeExecFrame({ type: "K", signal })).code).toBe("malformed");
  });

  test.each([-1, 256])("X status %s", (status) => {
    expect(refusal(() => encodeExecFrame({ type: "X", status })).code).toBe("malformed");
  });

  test("data frames over 1 MiB, unless split", () => {
    const data = Buffer.alloc(EXEC_FRAME_MAX_PAYLOAD_BYTES * 2 + 3, 7);
    expect(refusal(() => encodeExecFrame({ type: "I", data })).code).toBe("oversize");
    const frames = encodeExecDataFrames("I", data);
    expect(frames.map((frame) => frame.readUInt32BE(1))).toEqual([EXEC_FRAME_MAX_PAYLOAD_BYTES, EXEC_FRAME_MAX_PAYLOAD_BYTES, 3]);
    expect(encodeExecDataFrames("I", Buffer.alloc(0))).toEqual([]);
  });
});
