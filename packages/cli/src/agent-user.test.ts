import { describe, expect, test } from "vitest";

import { agentImageInputDigest, agentRuntimeImageTag } from "./agent-image.ts";
import { agentUser, agentUserRefusal, isAgentUser, setAgentUserHostForTest, type AgentUserHost } from "./agent-user.ts";
import { RUNFREE_RUNTIME_COMPONENTS } from "./embedded-assets.generated.ts";
import { startRuntime } from "./runtime/startup.ts";
import type { RuntimeContext, RuntimeIO } from "./runtime/types.ts";

function host(overrides: Partial<AgentUserHost> = {}): AgentUserHost {
  return { platform: "linux", uid: 1000, gid: 1000, vmBackend: false, ...overrides };
}

describe("the agent's user", () => {
  test.each([
    ["uid 1000", host(), "1000:1000"],
    ["uid 1000 with another group", host({ gid: 100 }), "1000:1000"],
    ["a second account", host({ uid: 1500, gid: 1501 }), "1500:1501"],
    ["the request proxy's uid", host({ uid: 1001, gid: 1001 }), "1001:1001"],
    ["a directory-service uid", host({ uid: 1_234_567_890, gid: 100 }), "1234567890:100"],
    ["macOS", host({ platform: "darwin", uid: 501, gid: 20 }), "1000:1000"],
    ["macOS root", host({ platform: "darwin", uid: 0, gid: 0 }), "1000:1000"],
    ["the VM backend", host({ uid: 1500, gid: 1500, vmBackend: true }), "1000:1000"],
  ])("%s", (_label, input, expected) => {
    expect(agentUserRefusal(input)).toBeUndefined();
    expect(agentUser(input)).toBe(expected);
  });

  test.each([
    ["root", host({ uid: 0, gid: 0 }), "root (uid 0)"],
    ["root with a normal group", host({ uid: 0, gid: 1000 }), "root (uid 0)"],
    ["a user in the root group", host({ uid: 1500, gid: 0 }), "uid 1500, gid 0"],
  ])("refuses %s, and never answers with a root id", (_label, input, named) => {
    expect(agentUserRefusal(input)).toContain(named);
    expect(agentUser(input)).toBe("1000:1000");
  });

  test.each(["0:0", "0:1000", "1000:0", "01000:1000", "1000", "1000:1000:1", "-1:1", "4294967295:1", "1000:1000 ", 1000, undefined])(
    "%s is not a valid agent user",
    (value) => expect(isAgentUser(value)).toBe(false),
  );
});

test("root is refused before any host command or Docker call", async () => {
  setAgentUserHostForTest(host({ uid: 0, gid: 0 }));
  const touched: string[] = [];
  const io = new Proxy({}, { get: (_target, name) => { touched.push(String(name)); return undefined; } }) as RuntimeIO;
  const context = new Proxy({}, { get: (_target, name) => { touched.push(String(name)); return undefined; } }) as RuntimeContext;
  await expect(startRuntime(context, io)).rejects.toThrow("cannot start an agent for root (uid 0)");
  await expect(startRuntime(context, io, true)).rejects.toThrow("Run runfree as a normal user");
  expect(touched).toEqual([]);
});

test("each user gets its own image identity; uid 1000 keeps the standard one", () => {
  const base = agentImageInputDigest();
  expect(base).toBe(RUNFREE_RUNTIME_COMPONENTS.agentImageInputDigest);
  setAgentUserHostForTest(host({ uid: 1500, gid: 1501 }));
  const mapped = agentImageInputDigest();
  expect(mapped).toMatch(/^sha256:[a-f0-9]{64}$/u);
  expect(mapped).not.toBe(base);
  expect(agentRuntimeImageTag()).toBe(`runfree/agent-runtime:${mapped.replace(":", "-")}`);
  setAgentUserHostForTest(host({ uid: 1500, gid: 1500 }));
  expect(agentImageInputDigest()).not.toBe(mapped);
});
