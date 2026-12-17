// Exec channel on macOS, live (VM runtime spec §8, VM-EX-1..4, VM-EX-6;
// plan phase M, M1): exec.vm.test.ts's assertions, one for one, over a
// host-opened `rf.ctl` stream to the guest bridge of an agent VM that rf-vz
// runs (MacVmFixture.boot: VzLauncher, the boot proof, the production muxes).

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { ExecCaptureError, type ExecOutcome, openExec } from "../../../../packages/cli/src/vm/exec-client.ts";
import { GUEST_BUSYBOX, GUEST_PATH, waitFor, waitForAsync } from "../fixture.ts";
import { leftoverMacFixtureState, type MacAgentVm, MacVmFixture } from "./mac-fixture.ts";

const fixture = MacVmFixture.create();
let vm: MacAgentVm;
beforeAll(async () => {
  vm = await fixture.boot();
});
afterAll(async () => {
  await fixture.disposeVms();
  expect(leftoverMacFixtureState()).toEqual([]);
});

const ROOT = { uid: 0, gid: 0 } as const;
const text = (b: Buffer) => b.toString("utf8");

/** A sink that keeps everything and lets a test wait for a substring. */
function collector() {
  const chunks: Buffer[] = [];
  return {
    sink: {
      write: (c: Buffer) => {
        chunks.push(c);
        return true;
      },
    },
    text: () => Buffer.concat(chunks).toString("utf8"),
  };
}

describe("identity and exit codes (VM-EX-1, VM-EX-2)", () => {
  test("a command runs as uid 1000, gid 1000, no supplementary groups, in a new session", async () => {
    const r = await vm.sh('id -u; id -g; id -G; [ "$(cut -d" " -f6 /proc/$$/stat)" = "$$" ] && echo session-leader');
    expect(r.status).toBe(0);
    expect(text(r.stdout)).toBe("1000\n1000\n1000\nsession-leader\n");
  });

  test("root is used only when asked for", async () => {
    expect(text((await vm.sh("id -u", ROOT)).stdout)).toBe("0\n");
  });

  test.each([
    ["exit 0", 0],
    ["exit 3", 3],
    ["kill -TERM $$", 143],
  ])("`%s` reports %i", async (script, status) => {
    expect((await vm.sh(script)).status).toBe(status);
  });

  test("a file that is not executable exits 126", async () => {
    expect((await vm.exec(["/rftest/not-executable"])).status).toBe(126);
  });

  test("a cwd that cannot be entered exits 126 before the command runs", async () => {
    const r = await vm.exec([GUEST_BUSYBOX, "sh", "-c", "echo ran > /tmp/cwd-ran"], { cwd: "/nonexistent" });
    expect(r.status).toBe(126);
    expect(text((await vm.sh("cat /tmp/cwd-ran 2>/dev/null || echo absent")).stdout)).toBe("absent\n");
  });

  test("PATH lookup uses the request's PATH: missing → 127, present → runs", async () => {
    expect((await vm.exec(["busybox", "true"], { env: { PATH: "/nowhere" } })).status).toBe(127);
    expect((await vm.exec(["no-such-command"], { env: { PATH: GUEST_PATH } })).status).toBe(127);
    expect((await vm.exec(["busybox", "true"], { env: { PATH: GUEST_PATH } })).status).toBe(0);
  });

  test("the guest gets exactly the request's environment", async () => {
    const r = await vm.exec([GUEST_BUSYBOX, "env"], { env: { PATH: GUEST_PATH, RF_ONE: "1" } });
    expect(text(r.stdout).split("\n").filter(Boolean).sort()).toEqual(["PATH=/run/rf", "RF_ONE=1"]);
  });
});

describe("pipes (VM-EX-6)", () => {
  test("stdin reaches the command; stdout and stderr stay apart", async () => {
    const r = await vm.sh("cat; echo to-stderr >&2", { stdin: "hello from the host\n" });
    expect(r.status).toBe(0);
    expect(text(r.stdout)).toBe("hello from the host\n");
    expect(text(r.stderr)).toBe("to-stderr\n");
  });

  test("capture over 1 MiB: the command is killed and nothing is returned (S14)", async () => {
    const pending = vm.sh("echo $$ > /tmp/flood.pid; exec cat /dev/zero");
    await expect(pending).rejects.toThrow(ExecCaptureError);
    await expect(pending).rejects.toThrow(/could not inspect .*output exceeded 1048576 bytes/);
    const pid = text((await vm.sh("cat /tmp/flood.pid")).stdout).trim();
    expect(pid).toMatch(/^[0-9]+$/);
    await waitForAsync(`the flooding guest process ${pid} to be killed`, async () => (await vm.sh(`kill -0 ${pid} 2>/dev/null`, ROOT)).status !== 0);
  });
});

describe("pty (VM-EX-1, VM-EX-6)", () => {
  test("a tty command gets a pty of the requested size, and a resize reaches it", async () => {
    const out = collector();
    const channel = openExec(
      vm.openExec(),
      { argv: [GUEST_BUSYBOX, "sh", "-c", 'tty; stty size; read line; stty size; echo "got:$line"'], uid: 1000, gid: 1000, cwd: "/", env: { PATH: GUEST_PATH } },
      { tty: true, rows: 24, cols: 80, stdout: out.sink },
    );
    await waitFor("the first `stty size`", () => out.text().includes("24 80"));
    expect(out.text()).toMatch(/^\/dev\/pts\/[0-9]+\r\n/);
    channel.resize(40, 100);
    channel.writeStdin(Buffer.from("x\r"));
    const outcome = await channel.exit;
    expect(outcome).toEqual({ kind: "exited", status: 0 });
    expect(out.text()).toContain("40 100");
    expect(out.text()).toContain("got:x");
  });
});

describe("host drop (VM-EX-3)", () => {
  test("dropping the host stream sends SIGHUP then SIGCONT to the command's process group", async () => {
    await vm.sh("rm -f /tmp/hup", ROOT);
    const out = collector();
    const stream = vm.openExec();
    const channel = openExec(
      stream,
      {
        // Stops itself: only SIGCONT lets the pending SIGHUP's trap run.
        argv: [GUEST_BUSYBOX, "sh", "-c", 'trap "echo hup > /tmp/hup; exit 0" HUP; echo "ready $$"; kill -STOP $$; echo resumed-without-hup'],
        uid: 1000,
        gid: 1000,
        cwd: "/",
        env: { PATH: GUEST_PATH },
      },
      { tty: false, stdout: out.sink },
    );
    const pid = await waitFor("the command's pid", () => /ready ([0-9]+)\n/.exec(out.text())?.[1]);
    await waitForAsync(`guest pid ${pid} to be stopped`, async () => text((await vm.sh(`grep '^State:' /proc/${pid}/status`)).stdout).includes("T (stopped)"));
    // The host side drops: a reset of the mux stream, as when the CLI dies.
    stream.destroy();
    const outcome: ExecOutcome = await channel.exit;
    expect(outcome.kind).toBe("lost");
    await waitForAsync("the SIGHUP trap's file", async () => text((await vm.sh("cat /tmp/hup 2>/dev/null; true")).stdout) === "hup\n");
    expect(out.text()).not.toContain("resumed-without-hup");
  });
});
