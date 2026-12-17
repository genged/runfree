import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// Fakes for every way the CLI reaches Docker or a host process. The VM stub
// and an unknown RUNFREE_BACKEND must refuse before any of them records a call.
const seams = vi.hoisted(() => ({
  dockerCalls: [] as string[],
  processCalls: [] as string[],
  commandContexts: 0,
  devSwitches: true,
}));

vi.mock("../dev-switches.ts", () => ({
  get DEV_SWITCHES_ENABLED() {
    return seams.devSwitches;
  },
}));

vi.mock("./docker-client.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./docker-client.ts")>();
  return {
    ...actual,
    createDockerClient: (...args: unknown[]) => {
      seams.dockerCalls.push("createDockerClient");
      return actual.createDockerClient(...(args as Parameters<typeof actual.createDockerClient>));
    },
    createAsyncDockerClient: (...args: unknown[]) => {
      seams.dockerCalls.push("createAsyncDockerClient");
      return actual.createAsyncDockerClient(...(args as Parameters<typeof actual.createAsyncDockerClient>));
    },
  };
});

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  const record = (name: string) => () => {
    seams.processCalls.push(name);
    throw new Error(`test: ${name} must not run`);
  };
  const fake = {
    ...actual,
    spawn: record("spawn"),
    spawnSync: record("spawnSync"),
    execFile: record("execFile"),
    execFileSync: record("execFileSync"),
    exec: record("exec"),
    execSync: record("execSync"),
    fork: record("fork"),
  };
  return { ...fake, default: fake };
});

vi.mock("../commands/context.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../commands/context.ts")>();
  return {
    ...actual,
    createCommandContext: (...args: Parameters<typeof actual.createCommandContext>) => {
      seams.commandContexts += 1;
      return actual.createCommandContext(...args);
    },
  };
});

import { CliError } from "../errors.ts";
import { runCli } from "../cli.ts";
import {
  createRuntimeBackend,
  createVmRuntimeBackend,
  parseRuntimeBackendName,
  RELEASE_BUILD_BACKEND_REFUSAL,
  RUNTIME_BACKEND_OPERATIONS,
  runtimeBackend,
  selectRuntimeBackend,
} from "./backend.ts";
import { dockerRuntimeBackend } from "./backend-docker.ts";
import { VM_BACKEND_BUILT_OPERATIONS } from "../vm/vm-backend.ts";

const FS_WRITES = ["writeFileSync", "mkdirSync", "openSync", "renameSync", "rmSync", "unlinkSync", "symlinkSync", "linkSync", "copyFileSync", "appendFileSync"] as const;

function recordFsWrites(): string[] {
  const writes: string[] = [];
  for (const name of FS_WRITES) {
    vi.spyOn(fs, name).mockImplementation(((...args: unknown[]) => {
      writes.push(`${name} ${String(args[0])}`);
      throw new Error(`test: fs.${name} must not run`);
    }) as never);
  }
  return writes;
}

function thrown(run: () => unknown): unknown {
  try {
    const result = run();
    return result instanceof Promise ? new Error("returned a promise instead of refusing") : new Error("did not refuse");
  } catch (error) {
    return error;
  }
}

beforeEach(() => {
  seams.dockerCalls.length = 0;
  seams.processCalls.length = 0;
  seams.commandContexts = 0;
  seams.devSwitches = true;
});

afterEach(() => {
  vi.restoreAllMocks();
  selectRuntimeBackend({});
});

describe("RUNFREE_BACKEND parse (VM-SEL-1, VM-SEL-2)", () => {
  it("defaults to docker when unset or empty", () => {
    expect(parseRuntimeBackendName({})).toBe("docker");
    expect(parseRuntimeBackendName({ RUNFREE_BACKEND: "" })).toBe("docker");
  });

  it("accepts docker and vm exactly", () => {
    expect(parseRuntimeBackendName({ RUNFREE_BACKEND: "docker" })).toBe("docker");
    expect(parseRuntimeBackendName({ RUNFREE_BACKEND: "vm" })).toBe("vm");
  });

  it.each(["podman", "VM", "Docker", " vm", "vm ", "qemu", "1"])("refuses %j, naming the accepted values", (value) => {
    const error = thrown(() => parseRuntimeBackendName({ RUNFREE_BACKEND: value }));
    expect(error).toBeInstanceOf(CliError);
    expect((error as Error).message).toContain("RUNFREE_BACKEND must be docker or vm");
    expect((error as Error).message).toContain(JSON.stringify(value));
  });

  it("escapes control characters and bounds the echoed value", () => {
    const message = (thrown(() => parseRuntimeBackendName({ RUNFREE_BACKEND: `x\u001b[31m${"y".repeat(200)}` })) as Error).message;
    expect(message).not.toContain("\u001b");
    expect(message).toContain("\\u001b");
    expect(message.length).toBeLessThan(220);
  });

  it("refuses an unknown value at the CLI entry before any command context, Docker call, process or file write", async () => {
    const writes = recordFsWrites();
    const projectRoot = path.join(os.tmpdir(), "runfree-backend-never-created");
    await expect(runCli(["--workspace", projectRoot, "status"], { RUNFREE_BACKEND: "podman" }))
      .rejects.toThrow(/RUNFREE_BACKEND must be docker or vm, not "podman"/);
    expect(seams.commandContexts).toBe(0);
    expect(seams.dockerCalls).toEqual([]);
    expect(seams.processCalls).toEqual([]);
    expect(writes).toEqual([]);
  });

  it("does not read the backend from project files: a .runfree/runfree.json naming vm leaves docker selected", async () => {
    const projectRoot = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-backend-project-"));
    try {
      fs.mkdirSync(path.join(projectRoot, ".runfree"));
      fs.writeFileSync(path.join(projectRoot, ".runfree", "runfree.json"), JSON.stringify({ backend: "vm", runtime: { backend: "vm" } }));
      const cwd = process.cwd();
      process.chdir(projectRoot);
      try {
        expect(selectRuntimeBackend({})).toBe(dockerRuntimeBackend);
      } finally {
        process.chdir(cwd);
      }
    } finally {
      fs.rmSync(projectRoot, { recursive: true, force: true });
    }
  });
});

describe("release build (VM-SEL-1)", () => {
  it.each(["vm", "docker", "", "podman"])("refuses RUNFREE_BACKEND=%j, naming the reclaim", (value) => {
    const error = thrown(() => parseRuntimeBackendName({ RUNFREE_BACKEND: value }, false));
    expect(error).toBeInstanceOf(CliError);
    expect((error as Error).message).toBe(RELEASE_BUILD_BACKEND_REFUSAL);
    expect((error as Error).message).toContain("Unset RUNFREE_BACKEND");
  });

  it("reclaim: with the variable unset a release build runs the Docker backend", () => {
    expect(parseRuntimeBackendName({}, false)).toBe("docker");
    seams.devSwitches = false;
    expect(selectRuntimeBackend({})).toBe(dockerRuntimeBackend);
  });

  it("refuses at the CLI entry before any command context, Docker call, process or file write", async () => {
    seams.devSwitches = false;
    const writes = recordFsWrites();
    const projectRoot = path.join(os.tmpdir(), "runfree-backend-release-never-created");
    await expect(runCli(["--workspace", projectRoot, "status"], { RUNFREE_BACKEND: "vm" })).rejects.toThrow(RELEASE_BUILD_BACKEND_REFUSAL);
    expect(seams.commandContexts).toBe(0);
    expect(seams.dockerCalls).toEqual([]);
    expect(seams.processCalls).toEqual([]);
    expect(writes).toEqual([]);
  });

  it("a developer build reads the variable (the switch is on unless the release build defines it off)", () => {
    expect(parseRuntimeBackendName({ RUNFREE_BACKEND: "vm" }, true)).toBe("vm");
  });
});

describe("backend selection", () => {
  it("selects the Docker backend by default and the VM stub for vm", () => {
    expect(createRuntimeBackend("docker")).toBe(dockerRuntimeBackend);
    expect(selectRuntimeBackend({})).toBe(dockerRuntimeBackend);
    expect(runtimeBackend()).toBe(dockerRuntimeBackend);
    const vm = selectRuntimeBackend({ RUNFREE_BACKEND: "vm" });
    expect(vm).not.toBe(dockerRuntimeBackend);
    expect(runtimeBackend()).toBe(vm);
  });

  it("both implementations cover exactly the listed operations", () => {
    const listed = [...RUNTIME_BACKEND_OPERATIONS].sort();
    expect(Object.keys(dockerRuntimeBackend).sort()).toEqual(listed);
    expect(Object.keys(createVmRuntimeBackend()).sort()).toEqual(listed);
    expect(new Set(listed).size).toBe(listed.length);
  });
});

// S2 (WP6.1 to WP6.5): the VM backend now builds every operation of the
// interface. That no session op falls back to Docker is proved in
// vm/vm-backend.test.ts ("session ops never fall back to Docker").
describe("VM backend: every operation built (S2)", () => {
  it("the built list is the whole interface", () => {
    expect([...VM_BACKEND_BUILT_OPERATIONS].sort()).toEqual([...RUNTIME_BACKEND_OPERATIONS].sort());
  });

  it("runfree deps (outside the interface) refuses on the VM backend before any runtime context, Docker call, process or file write", async () => {
    const writes = recordFsWrites();
    const projectRoot = path.join(os.tmpdir(), "runfree-backend-never-created");
    for (const args of [["deps", "plan"], ["deps", "reset", "--force"], ["deps", "install"]]) {
      await expect(runCli(["--workspace", projectRoot, ...args], { RUNFREE_BACKEND: "vm" }))
        .rejects.toThrow(/VM backend is not built yet: it cannot run deps.*RUNFREE_BACKEND=docker/s);
    }
    expect(seams.dockerCalls).toEqual([]);
    expect(seams.processCalls).toEqual([]);
    expect(writes).toEqual([]);
  });

});
