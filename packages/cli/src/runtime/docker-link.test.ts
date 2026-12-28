import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, expect, test } from "vitest";

import { captureAsync } from "./async-capture.ts";
import { closeDockerLinks, DOCKER_LINK_ENV, isProxyContainer, parseApiRead, parseRootExec, renderTemplate, spawnSyncLinked } from "./docker-link.ts";
import { failClosedSpawnStatus } from "./spawn-status.ts";

const PROXY = "a".repeat(64);
const SESSION = "b".repeat(64);

// A `docker` that speaks the two long-lived protocols and logs what each
// process was asked. One-shot calls answer `one-shot`.
const FAKE = `#!${process.execPath}
const fs = require("node:fs");
const args = process.argv.slice(2);
const log = (entry) => fs.appendFileSync(process.env.FAKE_LOG, JSON.stringify(entry) + "\\n");
const labels = (role) => ({ "com.docker.compose.service": "proxy", "io.runfree.project-id": "p", "io.runfree.container-role": role });
const box = (Id, role) => ({ Id, State: { Running: true, Paused: false }, Config: { User: "", Labels: labels(role) } });
const objects = { ["${PROXY}"]: box("${PROXY}", "proxy"), ["${SESSION}"]: box("${SESSION}", "session-agent") };
if (args[0] === "system") {
  let text = "";
  process.stdin.on("data", (chunk) => {
    text += chunk;
    for (let end; (end = text.indexOf("\\r\\n\\r\\n")) >= 0; text = text.slice(end + 4)) {
      const target = text.slice(4, text.indexOf(" HTTP"));
      log({ api: target });
      const id = /^\\/containers\\/([a-f0-9]{64})\\/json$/.exec(target)?.[1];
      const body = target === "/_ping" ? "OK" : target.startsWith("/containers/json") ? JSON.stringify(Object.values(objects)) : JSON.stringify(objects[id] ?? {});
      const status = target === "/_ping" || target.startsWith("/containers/json") || objects[id] ? "200 OK" : "404 Not Found";
      // Split on purpose: an answer may arrive in pieces.
      const answer = "HTTP/1.1 " + status + "\\r\\nContent-Length: " + body.length + "\\r\\n\\r\\n" + body;
      fs.writeSync(1, answer.slice(0, 20)); fs.writeSync(1, answer.slice(20));
    }
  });
} else if (args.includes("BUN_BE_BUN=1")) {
  log({ runner: args.find((arg) => /^[a-f0-9]{64}$/.test(arg)) });
  if (process.env.FAKE_NO_RUNNER) process.exit(127);
  const send = (answer) => fs.writeSync(1, JSON.stringify(answer) + "\\n");
  send({ id: 0 });
  let text = "";
  process.stdin.on("data", (chunk) => {
    text += chunk;
    for (let end; (end = text.indexOf("\\n")) >= 0; text = text.slice(end + 1)) {
      const { id, argv, input } = JSON.parse(text.slice(0, end));
      log({ ran: argv });
      if (argv[0] === "hang") continue;
      if (argv[0] === "die") process.exit(1);
      if (argv[0] === "absent") { send({ id, unstarted: true }); continue; }
      if (argv[0] === "flood") { send({ id, over: true }); continue; }
      const reply = () => send({ id, status: Number(argv[1] ?? 0), stdout: Buffer.from(argv[0] + ":" + Buffer.from(input ?? "", "base64")).toString("base64"), stderr: "" });
      if (argv[0] === "large") { send({ id, status: 0, stdout: Buffer.alloc(argv[1] * 1e6, "x").toString("base64"), stderr: "" }); continue; }
      if (argv[0] === "slow") setTimeout(reply, 100); else reply();
    }
  });
  process.stdin.on("end", () => process.exit(0));
} else {
  log({ oneShot: args });
  process.stdout.write("one-shot\\n");
}
`;

let dir: string;
let env: NodeJS.ProcessEnv;
let previous: string | undefined;

beforeEach(() => {
  previous = process.env[DOCKER_LINK_ENV];
  process.env[DOCKER_LINK_ENV] = "1";
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-link-test-"));
  fs.writeFileSync(path.join(dir, "docker"), FAKE, { mode: 0o755 });
  env = { PATH: `${dir}${path.delimiter}${process.env.PATH}`, FAKE_LOG: path.join(dir, "log") };
});

afterEach(() => {
  closeDockerLinks();
  if (previous === undefined) delete process.env[DOCKER_LINK_ENV];
  else process.env[DOCKER_LINK_ENV] = previous;
  fs.rmSync(dir, { recursive: true, force: true });
});

const logged = (): Array<Record<string, unknown>> => fs.existsSync(path.join(dir, "log"))
  ? fs.readFileSync(path.join(dir, "log"), "utf8").trim().split("\n").map((line) => JSON.parse(line))
  : [];
const count = (key: string): number => logged().filter((entry) => key in entry).length;
const rootExec = (id: string, ...command: string[]): string[] => ["exec", "--user", "0:0", "-i", id, ...command];

test("root commands in the proxy share one client and keep status and input", () => {
  const first = spawnSyncLinked("docker", rootExec(PROXY, "write", "0"), { env, input: "bytes" });
  const second = spawnSyncLinked("docker", rootExec(PROXY, "read", "3"), { env });
  expect([first.status, first.stdout]).toEqual([0, "write:bytes"]);
  expect([second.status, second.stdout]).toEqual([3, "read:"]);
  expect(count("runner")).toBe(1);
  expect(count("oneShot")).toBe(0);
});

test("a session container never gets a root channel, whatever its image labels claim", () => {
  expect(spawnSyncLinked("docker", rootExec(SESSION, "write"), { env }).stdout).toBe("one-shot\n");
  expect(count("runner")).toBe(0);
  expect(isProxyContainer({ Config: { User: "1001", Labels: { "com.docker.compose.service": "proxy", "io.runfree.project-id": "p", "io.runfree.container-role": "proxy" } } })).toBe(false);
});

test("a command whose client dies is reported as ended by a signal and never sent again", () => {
  const result = spawnSyncLinked("docker", rootExec(PROXY, "die"), { env });
  expect(failClosedSpawnStatus(result)).toEqual({ status: 143, signal: "SIGTERM" });
  expect(count("ran")).toBe(1);
  expect(count("oneShot")).toBe(0);
  // The path back: the next call opens a new client.
  expect(spawnSyncLinked("docker", rootExec(PROXY, "again"), { env }).stdout).toBe("again:");
  expect(count("runner")).toBe(2);
});

test("a command past its timeout reports 124, is never sent again, and does not block the next one", () => {
  const result = spawnSyncLinked("docker", rootExec(PROXY, "hang"), { env, timeout: 1_500 });
  expect(failClosedSpawnStatus(result)).toMatchObject({ status: 124, timedOut: true });
  expect(count("ran")).toBe(1);
  expect(count("oneShot")).toBe(0);
  expect(spawnSyncLinked("docker", rootExec(PROXY, "again"), { env }).stdout).toBe("again:");
});

test("output past maxBuffer is an error, not a short answer", () => {
  expect(spawnSyncLinked("docker", rootExec(PROXY, "flood"), { env }).status).toBeNull();
  expect(count("oneShot")).toBe(0);
});

test("a command that never started, and a proxy with no runner, use the one-shot client", () => {
  expect(spawnSyncLinked("docker", rootExec(PROXY, "absent"), { env }).stdout).toBe("one-shot\n");
  const bare = { ...env, FAKE_NO_RUNNER: "1", DOCKER_CONFIG: dir };
  expect(spawnSyncLinked("docker", rootExec(PROXY, "write"), { env: bare }).stdout).toBe("one-shot\n");
});

test("overlapping async commands each get their own answer", async () => {
  const [slow, fast] = await Promise.all([
    captureAsync("docker", rootExec(PROXY, "slow"), { env }),
    captureAsync("docker", rootExec(PROXY, "fast"), { env }),
  ]);
  expect([slow.stdout, fast.stdout]).toEqual(["slow:", "fast:"]);
  expect(count("runner")).toBe(1);
});

test("large input and a large unread answer do not block each other", async () => {
  const options = { env, timeout: 15_000, maxBuffer: 16 * 1024 * 1024 };
  const large = captureAsync("docker", rootExec(PROXY, "large", "4"), options);
  const echoed = spawnSyncLinked("docker", rootExec(PROXY, "echo"), { ...options, input: "y".repeat(4_000_000) });
  expect(echoed.stdout.length).toBe("echo:".length + 4_000_000);
  expect((await large).stdout.length).toBe(4_000_000);
});

test("a read the daemon does not answer with 200 goes to the one-shot client", () => {
  spawnSyncLinked("docker", ["inspect", PROXY], { env });
  expect(JSON.parse(spawnSyncLinked("docker", ["inspect", PROXY], { env }).stdout)[0].Id).toBe(PROXY);
  const before = count("oneShot");
  expect(spawnSyncLinked("docker", ["inspect", "c".repeat(64)], { env }).stdout).toBe("one-shot\n");
  expect(count("oneShot")).toBe(before + 1);
});

test.each([
  ["another user", ["exec", "--user", "1001:1001", PROXY, "id"]],
  ["extra environment", ["exec", "--env", "A=1", PROXY, "id"]],
  ["a detached command", ["exec", "--detach", PROXY, "id"]],
  ["a container name", ["exec", "proxy", "id"]],
  ["a write", ["container", "rm", "--force", PROXY]],
  ["an unknown filter", ["ps", "--quiet", "--filter", "ancestor=x"]],
  ["an unknown format", ["ps", "--format", "{{.Ports}}"]],
])("%s is left to the one-shot client", (_label, args) => {
  expect(parseRootExec(args)).toBeUndefined();
  expect(parseApiRead(args)).toBeUndefined();
});

test("templates render plain fields and labels, and refuse what Go might print differently", () => {
  const object = { Id: "x", State: { Running: true }, Config: { Labels: { a: "1" } }, List: [1] };
  expect(renderTemplate('{{.Id}}\t{{.State.Running}}\t{{index .Config.Labels "a"}}\t{{index .Config.Labels "b"}}', object)).toBe("x\ttrue\t1\t<no value>");
  expect(renderTemplate('{{.State.Running}}\t{{index .Config.Labels "b"}}', object)).toBe("true\t");
  expect(renderTemplate("{{json .List}}", object)).toBe("[1]");
  for (const template of ["{{.List}}", "{{.Missing}}", "{{range .List}}x{{end}}", "plain"]) expect(renderTemplate(template, object)).toBeUndefined();
});
