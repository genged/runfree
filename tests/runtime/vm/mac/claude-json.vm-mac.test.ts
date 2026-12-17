// Claude's ~/.claude.json on macOS, live (claude-json.ts; VM runtime spec
// VM-AG-5a; security rules FILE-1, FILE-3; plan phase M, M1):
// claude-json.vm.test.ts's assertions through rf-vz and the framework's
// virtiofs server.
//
//   host  <state>/claude-json/claude.json ──share (rw, its own folder)──▶ guest /mnt/cj/claude.json
//
// The guest's writes reach the host file. Guest root can then try to put a
// link, a hard link or a FIFO in the file's place; the host refuses each
// before any read or write, never touches the file a link names, and the
// next launch's preparation moves the entry aside (reclaim). Apple's virtiofs
// server may refuse to make a hard link or a FIFO at all: then the attack
// cannot be made on macOS, and the test checks exactly that (the host file
// is still a regular, single-link file) instead of the refusal.

import fs from "node:fs";
import path from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { CLAUDE_JSON_ASIDE_DIR, claudeJsonPath, ensureClaudeJson, readClaudeJson, UnsafeClaudeJsonError, updateClaudeJson } from "../../../../packages/cli/src/claude-json.ts";
import { SHARE_TAG } from "../fixture.ts";
import { leftoverMacFixtureState, type MacAgentVm, MacVmFixture } from "./mac-fixture.ts";

const ROOT = { uid: 0, gid: 0 } as const;
const OUTSIDE_BYTES = '{"auths":{"registry.example":{"auth":"c2VjcmV0"}},"mcpServers":{"x":{}}}\n';

const fixture = MacVmFixture.create();
const stateDir = fixture.paths.stateDir;
const file = claudeJsonPath(stateDir);
/** A host file next to the state folder, in no share: what a guest-made link would name. */
const outside = path.join(path.dirname(stateDir), "outside.json");
const logs: string[] = [];
let vm: MacAgentVm;

const ensure = () => ensureClaudeJson(stateDir, (l) => logs.push(l));
/** Runs as guest root after dropping the guest's caches (the host has just changed the folder). */
const guest = async (script: string) => {
  const r = await vm.sh(`echo 3 > /proc/sys/vm/drop_caches && ${script}`, ROOT);
  expect(r.status, r.stderr.toString()).toBe(0);
  return r.stdout.toString();
};
/** Like `guest`, but returns whether the step succeeded (the framework's virtiofs may refuse it). */
const guestTry = async (script: string): Promise<boolean> => (await vm.sh(`echo 3 > /proc/sys/vm/drop_caches && ${script}`, ROOT)).status === 0;
function expectOutsideUntouched(): void {
  expect(fs.readFileSync(outside, "utf8")).toBe(OUTSIDE_BYTES);
  expect(fs.statSync(outside).mode & 0o777).toBe(0o640);
}
function expectPlainFile(): void {
  const st = fs.lstatSync(file);
  expect(st.isFile()).toBe(true);
  expect(st.nlink).toBe(1);
}

beforeAll(async () => {
  fs.writeFileSync(outside, OUTSIDE_BYTES, { mode: 0o640 });
  ensure();
  vm = await fixture.boot({ shares: [{ name: "cj", hostPath: path.dirname(file), readOnly: false }] });
  await guest(`mount -t virtiofs ${SHARE_TAG} /mnt`);
});
afterAll(async () => {
  await fixture.disposeVms();
  expect(leftoverMacFixtureState()).toEqual([]);
});

describe("claude.json shared through its own folder on macOS (VM-AG-5a)", () => {
  test("the guest sees only claude.json; its writes reach the host file (they persist)", async () => {
    // `-A`: Apple's virtiofs server lists no ".." entry for a share's root.
    expect(await guest("ls -A /mnt/cj")).toBe("claude.json\n");
    await guest(`printf '{"hasCompletedOnboarding":true}\\n' > /mnt/cj/claude.json`);
    expect(readClaudeJson(file)).toBe('{"hasCompletedOnboarding":true}\n');
    ensure();
    expect(fs.readFileSync(file, "utf8")).toBe('{"hasCompletedOnboarding":true}\n');
  });

  test("guest root swaps the file for a link to a host file: the host refuses, the host file is unchanged; reclaim on the next launch", async () => {
    const made = await guestTry(`rm /mnt/cj/claude.json && ln -s ${outside} /mnt/cj/claude.json`);
    if (!made) {
      // The guest could not make the link: nothing to refuse, and the host side is a plain file again after reclaim.
      ensure();
      expectPlainFile();
      expectOutsideUntouched();
      return;
    }
    expect(fs.lstatSync(file).isSymbolicLink()).toBe(true);
    expect(() => readClaudeJson(file)).toThrow(UnsafeClaudeJsonError);
    expect(() => updateClaudeJson(file, () => "{}\n")).toThrow(/symbolic link/);
    expectOutsideUntouched();
    ensure();
    expectPlainFile();
    expect(fs.readFileSync(file, "utf8")).toBe("{}\n");
    expect(fs.readdirSync(path.dirname(file))).toEqual(["claude.json"]);
    expectOutsideUntouched();
  });

  test("guest root makes a hard link: refused; reclaim leaves only a fresh claude.json", async () => {
    const made = await guestTry("ln /mnt/cj/claude.json /mnt/cj/second");
    if (!made) {
      expectPlainFile();
      expect(fs.readdirSync(path.dirname(file))).toEqual(["claude.json"]);
      return;
    }
    expect(fs.lstatSync(file).nlink).toBe(2);
    expect(() => readClaudeJson(file)).toThrow(/hard link/);
    ensure();
    expect(fs.readdirSync(path.dirname(file))).toEqual(["claude.json"]);
    expect(fs.lstatSync(file).nlink).toBe(1);
  });

  test("guest root puts a FIFO in its place: refused at once, never blocking; reclaim replaces it", async () => {
    const made = await guestTry("rm /mnt/cj/claude.json && mkfifo /mnt/cj/claude.json");
    if (!made || !fs.lstatSync(file, { throwIfNoEntry: false })?.isFIFO()) {
      // The framework made no FIFO: the launch's preparation still leaves a plain file.
      ensure();
      expectPlainFile();
      expectOutsideUntouched();
      return;
    }
    const started = Date.now();
    expect(() => readClaudeJson(file)).toThrow(/a FIFO/);
    expect(() => updateClaudeJson(file, () => "{}\n")).toThrow(UnsafeClaudeJsonError);
    expect(Date.now() - started).toBeLessThan(2000);
    ensure();
    expectPlainFile();
    const aside = fs.readdirSync(path.join(stateDir, CLAUDE_JSON_ASIDE_DIR)).map((n) => fs.lstatSync(path.join(stateDir, CLAUDE_JSON_ASIDE_DIR, n)));
    expect(aside.some((st) => st.isFIFO())).toBe(true);
    expectOutsideUntouched();
  });

  test("guest root leaves a folder with a link to a host file: moved aside, never walked by a launch; the next launch keeps it for destroy (L1)", async () => {
    const made = await guestTry(`mkdir /mnt/cj/d && ln -s ${outside} /mnt/cj/d/evil`);
    ensure();
    expect(fs.readdirSync(path.dirname(file))).toEqual(["claude.json"]);
    expectOutsideUntouched();
    if (!made) return;
    logs.length = 0;
    ensure();
    const aside = path.join(stateDir, CLAUDE_JSON_ASIDE_DIR);
    const folders = fs.readdirSync(aside).filter((n) => fs.lstatSync(path.join(aside, n)).isDirectory());
    expect(folders.some((n) => fs.readdirSync(path.join(aside, n)).includes("evil"))).toBe(true);
    expect(logs.join("\n")).toMatch(/`runfree destroy` removes them/);
    expectOutsideUntouched();
  });
});
