import { describe, expect, test } from "vitest";

import { SlotAllocator, slotSourceIp } from "./slots.ts";

describe("session slots (VM-BR-5, D4)", () => {
  test("slot i maps to the proxy-side source 127.1.(i>>8).(i&255); out-of-range slots throw", () => {
    expect([1, 255, 256, 257, 4096].map(slotSourceIp)).toEqual(["127.1.0.1", "127.1.0.255", "127.1.1.0", "127.1.1.1", "127.1.16.0"]);
    for (const bad of [0, 4097, 1.5, -1]) expect(() => slotSourceIp(bad)).toThrow(/bad session slot/);
  });

  test("indexes are handed out once, released or not, until exhausted", () => {
    const slots = new SlotAllocator(3);
    const a = slots.allocate();
    slots.release(a as number);
    expect([a, slots.allocate(), slots.allocate(), slots.allocate()]).toEqual([1, 2, 3, undefined]);
    expect(slots.live).toBe(2);
  });

  test("reset (VM-PD-8) refuses while a slot is live; with none live it starts again at 1", () => {
    const slots = new SlotAllocator(1);
    slots.allocate();
    expect(() => slots.reset()).toThrow(/1 still live/);
    expect(slots.allocate()).toBeUndefined();
    slots.release(1);
    slots.reset();
    expect(slots.allocate()).toBe(1);
  });
});
