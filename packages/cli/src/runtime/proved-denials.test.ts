import { expect, test } from "vitest";

import { ProvedDenials } from "./proved-denials.ts";

const inputs = { proxy: ["id", { StartedAt: "t1", Pid: 7 }], nftShape: "s", routeBodies: ["r1", "r2"], gatewayIp: "10.0.0.1", approvedPorts: [80] };

test("nothing counts as proved until a clean proof records it", () => {
  const proved = new ProvedDenials(() => "lock-1");
  const key = proved.key(inputs);
  expect(proved.has(key)).toBe(false);
  proved.record(key);
  expect(proved.has(proved.key({ ...inputs }))).toBe(true);
  expect(proved.has(undefined)).toBe(false);
});

test.each([
  ["a restarted proxy", { proxy: ["id", { StartedAt: "t2", Pid: 8 }] }],
  ["a changed ruleset", { nftShape: "other" }],
  ["a changed route", { routeBodies: ["r1", "changed"] }],
  ["a changed gateway", { gatewayIp: "10.0.0.2" }],
  ["a new approved port", { approvedPorts: [80, 81] }],
])("%s runs the probes again", (_label, change) => {
  const proved = new ProvedDenials(() => "lock-1");
  proved.record(proved.key(inputs));
  expect(proved.has(proved.key({ ...inputs, ...change }))).toBe(false);
});

test("a proof made under another lifecycle lock does not count", () => {
  let owner = "lock-1";
  const proved = new ProvedDenials(() => owner);
  proved.record(proved.key(inputs));
  owner = "lock-2";
  expect(proved.has(proved.key(inputs))).toBe(false);
});
