import { describe, expect, test } from "vitest";

import {
  PROXY_USAGE,
  PROXY_USAGE_EXIT_CODE,
  runProxyMain,
  type ProxyRoles,
} from "./main.ts";

function fakeRoles(): { roles: ProxyRoles; calls: string[]; stderr: string[]; io: { stderr: (line: string) => void } } {
  const calls: string[] = [];
  const stderr: string[] = [];
  return {
    calls,
    stderr,
    io: { stderr: (line) => stderr.push(line) },
    roles: {
      entrypoint: async () => {
        calls.push("entrypoint");
        return 7;
      },
      server: async () => {
        calls.push("server");
      },
      vmEntry: async () => {
        calls.push("vm-entry");
      },
      privilegeProbe: async (name) => {
        calls.push(`privilege-probe ${name}`);
        return name === "control" ? 1 : undefined;
      },
    },
  };
}

describe("runfree-proxy dispatch", () => {
  test("defaults to the root entrypoint, the image CMD, and passes its exit code", async () => {
    const fake = fakeRoles();
    await expect(runProxyMain([], fake.roles, fake.io)).resolves.toBe(7);
    expect(fake.calls).toEqual(["entrypoint"]);
  });

  test("runs the named role only", async () => {
    const entry = fakeRoles();
    await expect(runProxyMain(["entrypoint"], entry.roles, entry.io)).resolves.toBe(7);
    expect(entry.calls).toEqual(["entrypoint"]);

    const server = fakeRoles();
    await expect(runProxyMain(["server"], server.roles, server.io)).resolves.toBeUndefined();
    expect(server.calls).toEqual(["server"]);
    expect(server.stderr).toEqual([]);
  });

  test.each([
    ["an unknown role", ["serve"]],
    ["an empty role", [""]],
    ["a flag", ["--help"]],
    ["extra arguments", ["server", "--port=1"]],
    ["vm-entry with an argument", ["vm-entry", "x"]],
    ["privilege-probe without a name", ["privilege-probe"]],
    ["privilege-probe with two names", ["privilege-probe", "control", "decisions"]],
  ])("refuses %s with the usage and exit 2 before loading any role", async (_label, args) => {
    const fake = fakeRoles();
    await expect(runProxyMain(args, fake.roles, fake.io)).resolves.toBe(PROXY_USAGE_EXIT_CODE);
    expect(fake.calls).toEqual([]);
    expect(fake.stderr).toEqual([PROXY_USAGE]);
  });

  test("runs vm-entry, which keeps the process alive", async () => {
    const fake = fakeRoles();
    await expect(runProxyMain(["vm-entry"], fake.roles, fake.io)).resolves.toBeUndefined();
    expect(fake.calls).toEqual(["vm-entry"]);
    expect(fake.stderr).toEqual([]);
  });

  test("runs a named privilege probe and passes its exit code; an unknown name gets the usage", async () => {
    const known = fakeRoles();
    await expect(runProxyMain(["privilege-probe", "control"], known.roles, known.io)).resolves.toBe(1);
    expect(known.calls).toEqual(["privilege-probe control"]);

    const unknown = fakeRoles();
    await expect(runProxyMain(["privilege-probe", "nft"], unknown.roles, unknown.io)).resolves.toBe(PROXY_USAGE_EXIT_CODE);
    expect(unknown.stderr).toEqual([PROXY_USAGE]);
  });
});
