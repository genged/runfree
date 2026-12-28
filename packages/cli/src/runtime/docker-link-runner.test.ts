// The root runner itself, on the declared Bun, with its three pinned values
// (the link directory, the proxy binary, and root's uid) pointed at a folder
// of the test user. The rest of the script is what runs in the proxy.

import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, test } from "vitest";

import { resolveDeclaredBun } from "../../../../tests/support/build-test-bundles.ts";
import { PROXY_RUNNER_SCRIPT } from "./docker-link.ts";

const bun = resolveDeclaredBun();

describe.skipIf("unavailable" in bun)("the proxy's root runner", () => {
  const runtime = "bun" in bun ? bun.bun : "";
  let root: string;
  let link: string;
  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-runner-"));
    link = path.join(root, "link");
  });
  afterEach(() => fs.rmSync(root, { recursive: true, force: true }));

  /** Sends every request, and closes the input, which ends the runner, once each has its answer. */
  async function run(requests: readonly object[]) {
    let script = PROXY_RUNNER_SCRIPT;
    for (const [pinned, local] of [['"/run/runfree-link"', JSON.stringify(link)], ['"/app/proxy/runfree-proxy"', JSON.stringify(runtime)], ["stat.uid !== 0", `stat.uid !== ${process.getuid?.()}`]] as const) {
      expect(script.split(pinned)).toHaveLength(2);
      script = script.replace(pinned, local);
    }
    const child = childProcess.spawn(runtime, ["-e", script], { env: { ...process.env, KEPT: "yes" }, stdio: ["pipe", "pipe", "ignore"] });
    const decode = (value?: string) => value === undefined ? undefined : Buffer.from(value, "base64").toString("utf8");
    const answers = new Map<number, Record<string, unknown>>();
    let pending = "";
    child.stdin.on("error", () => {});
    child.stdout.setEncoding("utf8").on("data", (chunk: string) => {
      const lines = (pending + chunk).split("\n");
      pending = lines.pop() ?? "";
      for (const line of lines) {
        const answer = JSON.parse(line);
        answers.set(answer.id, { ...answer, stdout: decode(answer.stdout), stderr: decode(answer.stderr) });
      }
      if (answers.size === requests.length + 1) child.stdin.end();
    });
    child.stdin.write(requests.map((request) => `${JSON.stringify(request)}\n`).join(""));
    const status = await new Promise<number | null>((resolve) => child.once("close", resolve));
    return { status, answers };
  }
  const input = (text: string) => Buffer.from(text).toString("base64");

  test("it says it is ready, then runs argv exactly, with input, both outputs, status, and environment", async () => {
    const { answers } = await run([{ id: 1, max: 1_000, argv: ["sh", "-c", 'cat; echo " $1 $KEPT"; echo err >&2; exit 7', "sh", "a b;$(c)"], input: input("in") }]);
    expect(answers.get(0)).toBeDefined();
    expect(answers.get(1)).toMatchObject({ status: 7, stdout: "in a b;$(c) yes\n", stderr: "err\n", over: false });
  });

  test("a sealed node script runs on the runner's own runtime, also inside a shell batch", async () => {
    const script = 'process.stdout.write(`${Boolean(process.versions.bun)} ${process.argv.slice(1).join()}`); process.exit(3)';
    const { answers } = await run([{ id: 1, max: 1_000, argv: ["node", "-e", script, "a", "-b"] }, { id: 2, max: 1_000, argv: ["sh", "-c", `node -e '${script}' c`] }]);
    expect(answers.get(1)).toMatchObject({ status: 3, stdout: "true a,-b" });
    expect(answers.get(2)).toMatchObject({ status: 3, stdout: "true c" });
  });

  test("a command killed by a signal, one that does not exist, and one past its output bound each say so", async () => {
    const { answers } = await run([
      { id: 1, max: 1_000, argv: ["sh", "-c", "kill -9 $$"] },
      { id: 2, max: 1_000, argv: ["runfree-no-such-command"] },
      { id: 3, max: 10, argv: ["sh", "-c", "while :; do echo 0123456789; done"] },
    ]);
    expect(answers.get(1)).toMatchObject({ status: 137 });
    expect(answers.get(2)).toEqual({ id: 2, unstarted: true, stdout: undefined, stderr: undefined });
    expect(answers.get(3)).toMatchObject({ over: true });
  });

  test.each([
    ["a symlink", () => { fs.mkdirSync(path.join(root, "elsewhere")); fs.symlinkSync(path.join(root, "elsewhere"), link); }],
    ["a directory others can write", () => { fs.mkdirSync(link); fs.chmodSync(link, 0o777); }],
    ["a file", () => fs.writeFileSync(link, "")],
  ])("a link directory that is %s is refused before any command runs", async (_label, prepare) => {
    prepare();
    const marker = path.join(root, "ran");
    const { status, answers } = await run([{ id: 1, max: 1_000, argv: ["touch", marker] }]);
    expect(status).not.toBe(0);
    expect(answers.size).toBe(0);
    expect(fs.existsSync(marker)).toBe(false);
    expect(fs.existsSync(path.join(root, "elsewhere", "node"))).toBe(false);
  });
});
