import fs from "node:fs";

import { describe, expect, test } from "vitest";

import {
  decodeMuxFrames,
  encodeMuxFrame,
  encodeMuxSync,
  MUX_DEFAULT_LIMITS,
  MUX_FRAME_TYPES,
  MUX_HEADER_BYTES,
  MUX_SERVICES,
  MUX_SYNC_FILLER_BYTES,
  MUX_SYNC_MAGIC,
  type MuxDecoded,
  type MuxErrorCode,
  type MuxFrame,
  MuxFrameDecoder,
  type MuxLimits,
  MuxProtocolError,
  MuxRefusedError,
  MuxRules,
  type MuxSide,
  type MuxVerdict,
  type MuxVmKind,
  type MuxPortName,
} from "./vm-mux-frames.ts";

type Repeat = { hex: string; count: number };
type VectorItem =
  | { type: "open"; id: number; service: number }
  | { type: "data"; id: number; hex?: string; repeat?: Repeat }
  | { type: "credit"; id: number; credit: number }
  | { type: "fin" | "rst"; id: number }
  | { type: "sync" };
type PeerFrame = { open: number; service: number } | { data: number; bytes: number } | { credit: number; value: number } | { fin: number } | { rst: number };
type Expect =
  | { open: number; service: number }
  | { refuse: number; reason: string }
  | { data: number; bytes: number }
  | { credit: number }
  | { fin: number }
  | { reset: number }
  | { dropped: number }
  | { fatal: MuxErrorCode };
type Step =
  | { peer: PeerFrame[]; expect: Expect[] }
  | { local: "open"; service: number; id?: number; refuse?: string }
  | { local: "consume"; id: number; bytes: number; credit: number }
  | { local: "data" | "fin" | "reset"; id: number; bytes?: number }
  | { openMany: { first: number; count: number; service: number } }
  | { live: number }
  | { budget: number };
type Script = { name: string; side: MuxSide; vm: MuxVmKind; port: MuxPortName; approved?: number[]; limits?: MuxLimits; steps: Step[] };
type Vectors = {
  limits: { maxPayloadBytes: number; maxStreams: number; initialWindow: number; maxWindow: number; budget: number };
  sync: { magicHex: string; nonceBytes: number; fillerBytes: number; fillerByte: number };
  services: Record<string, unknown>;
  frames: {
    valid: { name: string; hex: string; repeat?: Repeat; items: VectorItem[]; rest?: string }[];
    invalid: { name: string; hex: string; error: MuxErrorCode; headerOnly?: boolean }[];
  };
  scripts: Script[];
};

const vectors = JSON.parse(fs.readFileSync(new URL("../fixtures/vm-mux-frames.json", import.meta.url), "utf8")) as Vectors;

const repeatBytes = (r: Repeat | undefined): Buffer => (r ? Buffer.alloc(r.count, Buffer.from(r.hex, "hex")) : Buffer.alloc(0));

function toDecoded(item: VectorItem): MuxDecoded {
  if (item.type === "data") return { type: "data", id: item.id, data: item.hex !== undefined ? Buffer.from(item.hex, "hex") : repeatBytes(item.repeat) };
  return item;
}

function peerFrame(f: PeerFrame): MuxFrame {
  if ("open" in f) return { type: "open", id: f.open, service: f.service };
  if ("data" in f) return { type: "data", id: f.data, data: Buffer.alloc(f.bytes, 0x61) };
  if ("credit" in f) return { type: "credit", id: f.credit, credit: f.value };
  if ("fin" in f) return { type: "fin", id: f.fin };
  return { type: "rst", id: f.rst };
}

function verdictJson(v: MuxVerdict): Expect {
  switch (v.kind) {
    case "open":
      return { open: v.id, service: v.service };
    case "refuse":
      return { refuse: v.id, reason: v.reason };
    case "data":
      return { data: v.id, bytes: v.data.length };
    case "credit":
      return { credit: v.id };
    case "fin":
      return { fin: v.id };
    case "reset":
      return { reset: v.id };
    case "dropped":
      return { dropped: v.id };
  }
}

function protocolError(run: () => unknown): MuxProtocolError {
  try {
    run();
  } catch (error) {
    if (error instanceof MuxProtocolError) return error;
    throw error;
  }
  throw new Error("expected a mux protocol error");
}

describe("mux constants match the shared vectors", () => {
  test("limits, sync and services", () => {
    expect(vectors.limits).toEqual({
      maxPayloadBytes: 65536,
      maxStreams: MUX_DEFAULT_LIMITS.maxStreams,
      initialWindow: MUX_DEFAULT_LIMITS.initialWindow,
      maxWindow: MUX_DEFAULT_LIMITS.maxWindow,
      budget: MUX_DEFAULT_LIMITS.budget,
    });
    expect(vectors.sync.magicHex).toBe(MUX_SYNC_MAGIC.toString("hex"));
    expect(vectors.sync.fillerBytes).toBe(MUX_SYNC_FILLER_BYTES);
    const { sessionSlots, ...services } = vectors.services;
    expect(services).toEqual(MUX_SERVICES);
    expect(sessionSlots).toEqual([1, 4096]);
  });
});

describe("mux frame codec: shared vectors", () => {
  for (const v of vectors.frames.valid) {
    const bytes = Buffer.concat([Buffer.from(v.hex, "hex"), repeatBytes(v.repeat)]);
    test(`decodes: ${v.name}`, () => {
      expect(decodeMuxFrames(bytes)).toEqual(v.items.map(toDecoded));
    });
    test(`decodes one byte at a time: ${v.name}`, () => {
      const decoder = new MuxFrameDecoder();
      const items: MuxDecoded[] = [];
      for (let i = 0; i < bytes.length && !decoder.stopped; i += 1) items.push(...decoder.push(bytes.subarray(i, i + 1)));
      expect(items).toEqual(v.items.map(toDecoded));
    });
    if (v.rest !== undefined) {
      test(`keeps the bytes after a sync header: ${v.name}`, () => {
        const decoder = new MuxFrameDecoder();
        decoder.push(bytes);
        expect(decoder.rest().toString("hex")).toBe(v.rest);
      });
    } else {
      test(`encodes: ${v.name}`, () => {
        const frames = v.items.map(toDecoded) as MuxFrame[];
        expect(Buffer.concat(frames.map(encodeMuxFrame)).equals(bytes)).toBe(true);
      });
    }
  }
  for (const v of vectors.frames.invalid) {
    test(`refuses with ${v.error}: ${v.name}`, () => {
      expect(protocolError(() => decodeMuxFrames(Buffer.from(v.hex, "hex"))).code).toBe(v.error);
    });
    if (v.headerOnly) {
      test(`refuses at the header, before any payload: ${v.name}`, () => {
        const header = Buffer.from(v.hex, "hex");
        expect(header.length).toBe(MUX_HEADER_BYTES);
        const decoder = new MuxFrameDecoder();
        expect(decoder.push(header.subarray(0, 7))).toEqual([]);
        expect(protocolError(() => decoder.push(header.subarray(7))).code).toBe(v.error);
        // The decoder stays failed; later bytes are never buffered.
        expect(protocolError(() => decoder.push(Buffer.alloc(1))).code).toBe(v.error);
      });
    }
  }

  test("the encoder refuses what the decoder would refuse", () => {
    expect(() => encodeMuxFrame({ type: "data", id: 1, data: Buffer.alloc(0) })).toThrow(RangeError);
    expect(() => encodeMuxFrame({ type: "data", id: 1, data: Buffer.alloc(65537) })).toThrow(RangeError);
    expect(() => encodeMuxFrame({ type: "credit", id: 1, credit: 0 })).toThrow(RangeError);
    expect(() => encodeMuxFrame({ type: "credit", id: 1, credit: 262145 })).toThrow(RangeError);
    expect(() => encodeMuxFrame({ type: "fin", id: -1 })).toThrow(RangeError);
    expect(() => encodeMuxFrame({ type: "open", id: 2 ** 32, service: 1 })).toThrow(RangeError);
  });

  test("sync bytes: one full frame of filler, MAGIC, nonce", () => {
    const nonce = Buffer.alloc(16, 7);
    const sync = encodeMuxSync(nonce);
    expect(sync.length).toBe(65544 + 32);
    expect(sync.subarray(0, 65544).every((b) => b === 0xff)).toBe(true);
    expect(sync.subarray(65544, 65560).equals(MUX_SYNC_MAGIC)).toBe(true);
    expect(sync.subarray(65560).equals(nonce)).toBe(true);
    expect(() => encodeMuxSync(Buffer.alloc(15))).toThrow(RangeError);
    // A reader in the middle of the largest frame swallows its rest, then sees a 0xFF type byte.
    const decoder = new MuxFrameDecoder();
    const header = Buffer.alloc(8);
    header[4] = MUX_FRAME_TYPES.data;
    header.writeUIntBE(65536, 5, 3);
    expect(decoder.push(Buffer.concat([header, Buffer.alloc(100), sync]))).toEqual([{ type: "data", id: 0, data: Buffer.concat([Buffer.alloc(100), Buffer.alloc(65436, 0xff)]) }, { type: "sync" }]);
  });
});

function runScript(s: Script): void {
  const approved = new Set(s.approved ?? []);
  const rules = new MuxRules({ side: s.side, vm: s.vm, port: s.port, approved: s.side === "host" ? () => approved : "any", limits: s.limits });
  for (const step of s.steps) {
    if ("peer" in step) {
      const got: Expect[] = [];
      for (const f of step.peer) {
        try {
          got.push(verdictJson(rules.peerFrame(peerFrame(f))));
        } catch (error) {
          if (!(error instanceof MuxProtocolError)) throw error;
          got.push({ fatal: error.code });
          break;
        }
      }
      expect(got).toEqual(step.expect);
      if (got.some((g) => "fatal" in g)) return;
    } else if ("openMany" in step) {
      for (let i = 0; i < step.openMany.count; i += 1) {
        const id = step.openMany.first + 2 * i;
        expect(rules.peerFrame({ type: "open", id, service: step.openMany.service })).toEqual({ kind: "open", id, service: step.openMany.service });
      }
    } else if ("live" in step) {
      expect(rules.size).toBe(step.live);
    } else if ("budget" in step) {
      expect(rules.budgetUsed).toBe(step.budget);
    } else if (step.local === "open") {
      if (step.refuse !== undefined) {
        let refused: unknown;
        try {
          rules.localOpen(step.service);
        } catch (error) {
          refused = error;
        }
        expect(refused).toBeInstanceOf(MuxRefusedError);
        expect((refused as MuxRefusedError).reason).toBe(step.refuse);
      } else {
        expect(rules.localOpen(step.service)).toBe(step.id);
      }
    } else if (step.local === "consume") {
      expect(rules.consumed(step.id, step.bytes)).toBe(step.credit);
    } else if (step.local === "data") {
      rules.localData(step.id, step.bytes ?? 0);
    } else if (step.local === "fin") {
      rules.localFin(step.id);
    } else {
      rules.localReset(step.id);
    }
  }
}

describe("mux stream rules: shared scripts", () => {
  for (const s of vectors.scripts) test(`${s.side} ${s.vm} ${s.port}: ${s.name}`, () => runScript(s));
});

describe("mux stream rules: properties beyond the vectors", () => {
  test("host-service approval is read at OPEN time (a reload applies to new streams)", () => {
    const approved = new Set<number>();
    const rules = new MuxRules({ side: "host", vm: "proxy", port: "rf.net", approved: () => approved });
    expect(rules.peerFrame({ type: "open", id: 1, service: 208443 })).toEqual({ kind: "refuse", id: 1, reason: "forbidden" });
    approved.add(8443);
    expect(rules.peerFrame({ type: "open", id: 3, service: 208443 })).toEqual({ kind: "open", id: 3, service: 208443 });
  });

  test("a sync clears every stream; peer ids start over, local ids keep rising", () => {
    const rules = new MuxRules({ side: "host", vm: "agent", port: "rf.ctl", approved: () => new Set() });
    expect(rules.localOpen(MUX_SERVICES.exec)).toBe(2);
    rules.clear();
    expect(rules.size).toBe(0);
    expect(rules.budgetUsed).toBe(0);
    expect(rules.localOpen(MUX_SERVICES.exec)).toBe(4);
    const net = new MuxRules({ side: "host", vm: "agent", port: "rf.net", approved: () => new Set() });
    expect(net.peerFrame({ type: "open", id: 9, service: MUX_SERVICES.egress }).kind).toBe("open");
    net.clear();
    expect(net.peerFrame({ type: "open", id: 1, service: MUX_SERVICES.egress }).kind).toBe("open");
  });

  test("the receive budget stays within its limit under any consume pattern", () => {
    const limits = { maxStreams: 16, initialWindow: 8, maxWindow: 64, budget: 100 };
    const rules = new MuxRules({ side: "host", vm: "agent", port: "rf.net", approved: () => new Set(), limits });
    const ids = [1, 3, 5, 7, 9, 11];
    for (const id of ids) rules.peerFrame({ type: "open", id, service: MUX_SERVICES.egress });
    const avail = new Map(ids.map((id) => [id, 8]));
    for (let round = 0; round < 200; round += 1) {
      const id = ids[round % ids.length] as number;
      const n = avail.get(id) as number;
      if (n > 0) rules.peerFrame({ type: "data", id, data: Buffer.alloc(n) });
      const credit = rules.consumed(id, n);
      avail.set(id, credit);
      expect(credit).toBeLessThanOrEqual(limits.maxWindow);
      expect(rules.budgetUsed).toBeLessThanOrEqual(limits.budget);
    }
  });

  test("localData past the credit is a caller bug, not a silent overrun", () => {
    const rules = new MuxRules({ side: "host", vm: "agent", port: "rf.ctl", approved: () => new Set() });
    const id = rules.localOpen(MUX_SERVICES.exec);
    expect(() => rules.localData(id, MUX_DEFAULT_LIMITS.initialWindow + 1)).toThrow();
    rules.localFin(id);
    expect(() => rules.localData(id, 1)).toThrow();
  });
});
