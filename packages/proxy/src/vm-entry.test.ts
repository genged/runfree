import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";

import { describe, expect, test } from "vitest";

import { SESSION_ELIGIBILITY_PATH } from "@runfree/runtime-contracts/session-file";
import {
  PROXY_EVENT_LINE_PREFIX,
  PROXY_EVENT_MAX_LINE_BYTES,
  PROXY_VM_DIALER_UPSTREAM,
  PROXY_VM_PATHS,
} from "@runfree/runtime-contracts/vm-control";

import { serverLaunchCommand, verifyServerDeniedCommands, verifyServerStatusText } from "./entrypoint.ts";
import { PROXY_UPSTREAM_ENV, proxyUpstreamFromEnv } from "./proxy-upstream.ts";
import {
  PRIVILEGE_PROBE_ERROR,
  PRIVILEGE_PROBE_REFUSED,
  PRIVILEGE_PROBE_SUCCEEDED,
  PRIVILEGE_PROBES,
  bridgeHostServices,
  createConsoleBudget,
  createEventLineForwarder,
  findOAuthDisk,
  runPrivilegeProbe,
  vmBaseEnv,
  vmServerDeniedCommandProbes,
  vmServerEnv,
  type PrivilegeProbeName,
} from "./vm-entry.ts";

describe("server environment in the proxy VM", () => {
  test("the server gets the dialer seam, the project and the hold window, in effective-root mode", () => {
    const env = vmServerEnv({ projectId: "0123456789ab", writeApprovalHoldSeconds: 45 });
    expect(proxyUpstreamFromEnv(env)).toEqual({ proxyUrl: PROXY_VM_DIALER_UPSTREAM });
    expect(env.RUNFREE_PROJECT_ID).toBe("0123456789ab");
    expect(env.RUNFREE_WRITE_APPROVAL_HOLD_SECONDS).toBe("45");
    expect(env.RUNFREE_EFFECTIVE_PROXY_ROOT).toBe(PROXY_VM_PATHS.effectiveRoot);
    expect(env.PROXY_POLICY_PATH).toBeUndefined();
    expect(env.CA_KEY).toBe(PROXY_VM_PATHS.caKey);
  });

  test("vm-entry's own environment does not carry the seam", () => {
    expect(vmBaseEnv()[PROXY_UPSTREAM_ENV]).toBeUndefined();
  });
});

describe("VM-PX-4: the proxy VM's privilege probes", () => {
  test("the probes cover the decisions folder, eligibility, active.json and the control socket, each run under setpriv as this binary", () => {
    expect(Object.values(PRIVILEGE_PROBES).map((probe) => probe.target)).toEqual([
      "/run/runfree-approvals/decisions/probe",
      SESSION_ELIGIBILITY_PATH,
      `${PROXY_VM_PATHS.effectiveRoot}/active.json`,
      PROXY_VM_PATHS.controlSocket,
    ]);
    expect(vmServerDeniedCommandProbes("/bin/runfree-proxy")).toEqual(
      Object.keys(PRIVILEGE_PROBES).map((name) => ({ command: "/bin/runfree-proxy", args: ["privilege-probe", name], deniedStatus: PRIVILEGE_PROBE_REFUSED })),
    );
  });

  const fakeIo = (failure: string | undefined) => {
    const attempts: string[] = [];
    const stderr: string[] = [];
    const act = (target: string) => {
      attempts.push(target);
      if (failure !== undefined) throw Object.assign(new Error(failure), { code: failure });
    };
    return {
      attempts,
      stderr,
      io: { openForWrite: act, connect: async (target: string) => act(target), stderr: (text: string) => stderr.push(text) },
    };
  };

  test.each(Object.keys(PRIVILEGE_PROBES) as PrivilegeProbeName[])("%s: refused with EACCES or EPERM → exit 1", async (name) => {
    for (const code of ["EACCES", "EPERM"]) {
      const fake = fakeIo(code);
      await expect(runPrivilegeProbe(name, fake.io)).resolves.toBe(PRIVILEGE_PROBE_REFUSED);
      expect(fake.attempts).toEqual([PRIVILEGE_PROBES[name].target]);
    }
  });

  test.each(Object.keys(PRIVILEGE_PROBES) as PrivilegeProbeName[])("%s: the action worked → exit 0, which fails the proof", async (name) => {
    const fake = fakeIo(undefined);
    await expect(runPrivilegeProbe(name, fake.io)).resolves.toBe(PRIVILEGE_PROBE_SUCCEEDED);
    expect(fake.stderr.join("\n")).toContain("succeeded");
  });

  test("another error (a missing folder) → exit 3, which also fails the proof", async () => {
    const fake = fakeIo("ENOENT");
    await expect(runPrivilegeProbe("decisions", fake.io)).resolves.toBe(PRIVILEGE_PROBE_ERROR);
  });

  test("any probe that does not report a refusal kills the server: the proof throws", () => {
    const probes = vmServerDeniedCommandProbes("/bin/runfree-proxy");
    const run = (status: number) => () => verifyServerDeniedCommands(() => ({ status, signal: null, stdout: "", stderr: "", error: undefined }), probes);
    expect(run(PRIVILEGE_PROBE_REFUSED)).not.toThrow();
    expect(run(PRIVILEGE_PROBE_SUCCEEDED)).toThrow(/unexpectedly succeeded/);
    expect(run(PRIVILEGE_PROBE_ERROR)).toThrow(/did not report a refusal/);
    expect(run(127)).toThrow(/unavailable/);
    let calls = 0;
    expect(() => verifyServerDeniedCommands((probe) => {
      calls += 1;
      return { status: probe.args[1] === "control" ? 0 : 1, signal: null, stdout: "", stderr: "", error: undefined };
    }, probes)).toThrow(/privilege-probe control/);
    expect(calls).toBe(4);
  });
});

describe("VM-PX-8: event lines", () => {
  test("whole lines get the prefix once; partial lines wait; stdout and stderr chunks never tear a line", () => {
    const out: string[] = [];
    const forward = createEventLineForwarder((text) => out.push(text));
    forward.push("proxy: listen");
    expect(out).toEqual([]);
    forward.push("ing on :8080\nproxy-denial: {}\r\n");
    forward.push(Buffer.from("tail"));
    forward.end();
    expect(out).toEqual([
      `${PROXY_EVENT_LINE_PREFIX}proxy: listening on :8080\n`,
      `${PROXY_EVENT_LINE_PREFIX}proxy-denial: {}\n`,
      `${PROXY_EVENT_LINE_PREFIX}tail\n`,
    ]);
  });

  test("a line over the limit is cut once and marked; the next line is whole", () => {
    const out: string[] = [];
    const forward = createEventLineForwarder((text) => out.push(text));
    forward.push("x".repeat(PROXY_EVENT_MAX_LINE_BYTES + 10));
    forward.push("y".repeat(100));
    forward.push("\nnext\n");
    expect(out).toHaveLength(2);
    expect(out[0]).toBe(`${PROXY_EVENT_LINE_PREFIX}${"x".repeat(PROXY_EVENT_MAX_LINE_BYTES)} [line cut]\n`);
    expect(out[1]).toBe(`${PROXY_EVENT_LINE_PREFIX}next\n`);
  });
});

describe("VM-PX-7: the OAuth disk", () => {
  test("found by its serial among virtio disks; absent when no disk carries it", () => {
    const sys = fs.mkdtempSync(path.join(os.tmpdir(), "rf-sys-block-"));
    try {
      for (const [name, serial] of [["vda", ""], ["vdb", "rf-oauth\n"], ["loop0", "rf-oauth"]] as const) {
        fs.mkdirSync(path.join(sys, name));
        fs.writeFileSync(path.join(sys, name, "serial"), serial);
      }
      expect(findOAuthDisk(sys)).toBe("/dev/vdb");
      fs.writeFileSync(path.join(sys, "vdb", "serial"), "other");
      expect(findOAuthDisk(sys)).toBeUndefined();
      expect(findOAuthDisk(path.join(sys, "missing"))).toBeUndefined();
    } finally {
      fs.rmSync(sys, { recursive: true, force: true });
    }
  });
});

describe("VM-PX-4: no capability survives the drop in the VM", () => {
  const status = (caps: Partial<Record<"CapInh" | "CapPrm" | "CapEff" | "CapBnd" | "CapAmb", string>>) => [
    "Uid:\t1001\t1001\t1001\t1001",
    "Gid:\t1001\t1001\t1001\t1001",
    "Groups:\t",
    "NoNewPrivs:\t1",
    ...Object.entries({ CapInh: "0", CapPrm: "0", CapEff: "0", CapBnd: "0", CapAmb: "0", ...caps }).map(([key, value]) => `${key}:\t${value}`),
  ].join("\n");

  test("the VM launch drops the whole bounding set; Docker's stays as it was", () => {
    expect(serverLaunchCommand("all").args).toContain("--bounding-set=-all");
    expect(serverLaunchCommand().args).toContain("--bounding-set=-net_admin,-net_raw");
  });

  test("a server that keeps CAP_SYS_PTRACE passes the Docker check but fails the VM one", () => {
    const ptrace = (1n << 19n).toString(16);
    expect(() => verifyServerStatusText(status({ CapBnd: ptrace }))).not.toThrow();
    expect(() => verifyServerStatusText(status({ CapBnd: ptrace }), true)).toThrow(/CapBnd is not empty/);
    expect(() => verifyServerStatusText(status({ CapPrm: ptrace, CapEff: ptrace }), true)).toThrow(/CapPrm is not empty/);
    expect(() => verifyServerStatusText(status({}), true)).not.toThrow();
  });
});

describe("console budget: a flooding server cannot hold PID 1", () => {
  test("lines over the budget are dropped and counted; the count is reported when the budget returns", () => {
    let now = 0;
    const out: string[] = [];
    const write = createConsoleBudget((text) => out.push(text), { bytesPerSecond: 100, burstBytes: 100, nowMs: () => now });
    const line = `${"x".repeat(49)}\n`;
    for (let index = 0; index < 10; index += 1) write(line);
    expect(out).toEqual([line, line]);
    now = 5_000;
    write(line);
    expect(out).toHaveLength(3);
    expect(out[2]).toBe(`${PROXY_EVENT_LINE_PREFIX}vm-entry: 8 proxy output lines dropped (console rate cap)\n${line}`);
  });
});

describe("hostsvc: the bridge's host-service listeners over its stdin and stdout", () => {
  function pipes() {
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const written: string[] = [];
    stdin.on("data", (chunk: Buffer) => written.push(chunk.toString()));
    return { stdin, stdout, written };
  }

  test("one ports line out, ok back", async () => {
    const { stdin, stdout, written } = pipes();
    const set = bridgeHostServices(stdin, stdout);
    const done = set([22, 8080]);
    await new Promise((resolve) => setImmediate(resolve));
    expect(written.join("")).toBe("ports 22 8080\n");
    stdout.write("ok\n");
    await expect(done).resolves.toBeUndefined();
    const empty = set([]);
    stdout.write("ok\n");
    await expect(empty).resolves.toBeUndefined();
    expect(written.join("")).toBe("ports 22 8080\nports\n");
  });

  test("an err reply, an unknown reply, a closed stdout and a silent bridge all reject", async () => {
    const a = pipes();
    const setA = bridgeHostServices(a.stdin, a.stdout);
    const failed = setA([1]);
    a.stdout.write("err bind 127.2.0.1:1: address in use\n");
    await expect(failed).rejects.toThrow("bind 127.2.0.1:1");
    const unknown = setA([1]);
    a.stdout.write("maybe\n");
    await expect(unknown).rejects.toThrow("unknown reply");
    const closed = setA([1]);
    a.stdout.end();
    await expect(closed).rejects.toThrow("closed its stdout");
    const b = pipes();
    await expect(bridgeHostServices(b.stdin, b.stdout, 20)([1])).rejects.toThrow("did not answer");
  });
});
