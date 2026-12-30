import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, test } from "vitest";

const script = path.resolve(import.meta.dirname, "accept-apt-pins.sh");
const LOCK = "packages/agent-runtime/runtime-inputs.lock.json";
const ASSETS = "packages/cli/src/embedded-assets.generated.ts";
// The script runs only on GitHub's Ubuntu runners; macOS has no dpkg.
const hasTools = ["jq", "dpkg"].every((tool) => childProcess.spawnSync(tool, ["--version"]).status === 0);

type Lock = { images: Record<string, string>; apt: { snapshot: unknown; sources: string; packages: Record<string, unknown> } };
const current = (): Lock => ({
  images: { agentBase: "ubuntu@sha256:1" },
  apt: { snapshot: "20261216T120000Z", sources: "archive", packages: { curl: "8.18.0-1ubuntu2.9", git: "1:2.53.0-1ubuntu1.2" } },
});
const text = (lock: unknown): string => `${JSON.stringify(lock, null, 2)}\n`;

let root: string;
let incoming: string;

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-accept-apt-pins-")));
  incoming = path.join(root, "incoming");
  for (const dir of [incoming, path.dirname(path.join(root, LOCK)), path.dirname(path.join(root, ASSETS))]) fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(root, LOCK), text(current()));
  fs.writeFileSync(path.join(root, ASSETS), "old\n");
  propose((lock) => {
    lock.apt.snapshot = "20261228T130000Z";
    lock.apt.packages.curl = "8.18.0-1ubuntu2.10";
  });
  fs.writeFileSync(path.join(incoming, "embedded-assets.generated.ts"), "new\n");
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

function propose(change: (lock: Lock) => void): void {
  const lock = current();
  lock.apt.snapshot = "20261228T130000Z";
  change(lock);
  fs.writeFileSync(path.join(incoming, "runtime-inputs.lock.json"), text(lock));
}

const run = () => childProcess.spawnSync(script, [incoming], { cwd: root, encoding: "utf8" });

describe.skipIf(!hasTools)("accept-apt-pins.sh", () => {
  test("applies a newer snapshot with newer versions and lists them", () => {
    const result = run();

    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain("`20261216T120000Z` -> `20261228T130000Z`");
    expect(result.stdout).toContain("- `curl`: `8.18.0-1ubuntu2.9` -> `8.18.0-1ubuntu2.10`");
    expect(result.stdout).not.toContain("git");
    expect(JSON.parse(fs.readFileSync(path.join(root, LOCK), "utf8")).apt.packages.curl).toBe("8.18.0-1ubuntu2.10");
    expect(fs.readFileSync(path.join(root, ASSETS), "utf8")).toBe("new\n");
  });

  test.each<[string, () => void, string]>([
    ["another field", () => propose((lock) => { lock.images.agentBase = "evil@sha256:2"; }), "changes more than"],
    ["an apt source", () => propose((lock) => { lock.apt.sources = "evil"; }), "changes more than"],
    ["an added package", () => propose((lock) => { lock.apt.packages.wget = "1"; }), "package list"],
    ["a removed package", () => propose((lock) => { delete lock.apt.packages.git; }), "package list"],
    ["a version that moves back", () => propose((lock) => { lock.apt.packages.curl = "8.18.0-1ubuntu2.8"; }), "curl moves back"],
    ["shell or Markdown text in a version", () => propose((lock) => { lock.apt.packages.curl = "9`$(id)`"; }), "curl is malformed"],
    ["a second line in a version", () => propose((lock) => { lock.apt.packages.curl = "9\nx"; }), "curl is malformed"],
    ["a version that is not a string", () => propose((lock) => { lock.apt.packages.curl = 9; }), "not a string"],
    ["an unchanged snapshot", () => propose((lock) => { lock.apt.snapshot = "20261216T120000Z"; }), "does not move forward"],
    ["a future snapshot", () => propose((lock) => { lock.apt.snapshot = "29990101T000000Z"; }), "in the future"],
    ["a malformed snapshot", () => propose((lock) => { lock.apt.snapshot = "20261228"; }), "malformed"],
    ["a duplicate key", () => {
      const file = path.join(incoming, "runtime-inputs.lock.json");
      fs.writeFileSync(file, fs.readFileSync(file, "utf8").replace('"images"', '"images": {},\n  "images"'));
    }, "not canonical"],
    ["an extra file", () => fs.writeFileSync(path.join(incoming, "extra"), ""), "exactly two files"],
    ["a symlink", () => {
      const file = path.join(incoming, "embedded-assets.generated.ts");
      fs.rmSync(file);
      fs.symlinkSync("/etc/passwd", file);
    }, "not a regular file"],
    ["an oversized file", () => fs.writeFileSync(path.join(incoming, "embedded-assets.generated.ts"), Buffer.alloc(4_194_305)), "too large"],
  ])("refuses %s and writes nothing", (_name, change, message) => {
    change();
    const result = run();

    expect(result.status).toBe(1);
    expect(result.stderr).toContain(message);
    expect(result.stdout).toBe("");
    expect(fs.readFileSync(path.join(root, LOCK), "utf8")).toBe(text(current()));
    expect(fs.readFileSync(path.join(root, ASSETS), "utf8")).toBe("old\n");
  });
});
