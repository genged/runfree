// Claude's ~/.claude.json on the VM backend, live (claude-json.ts; VM runtime
// spec VM-AG-5a; security rules FILE-1, FILE-3).
//
//   host  <state>/claude-json/claude.json ──share (rw, its own folder)──▶ guest /mnt/cj/claude.json
//
// The guest's writes reach the host file (they persist across sessions). Guest
// root can then put a link, a hard link or a FIFO in the file's place; the host
// refuses each before any read or write, never touches the file a link names,
// and the next launch's preparation moves the entry aside (reclaim).

import fs from "node:fs";
import path from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { CLAUDE_JSON_ASIDE_DIR, claudeJsonPath, ensureClaudeJson, readClaudeJson, UnsafeClaudeJsonError, updateClaudeJson } from "../../../packages/cli/src/claude-json.ts";
import type { ConfineShare } from "../../../packages/cli/src/vm/confine.ts";
import { type AgentVm, leftoverFixtureState, SHARE_TAG, VmFixture } from "./fixture.ts";

const ROOT = { uid: 0, gid: 0 } as const;
const OUTSIDE_BYTES = '{"auths":{"registry.example":{"auth":"c2VjcmV0"}},"mcpServers":{"x":{}}}\n';

const fixture = VmFixture.create();
const stateDir = fixture.folders.stateDir;
const file = claudeJsonPath(stateDir);
/** A host file next to the state folder, in no share: what a guest-made link would name. */
const outside = path.join(path.dirname(stateDir), "outside.json");
const logs: string[] = [];
let vm: AgentVm;

const ensure = () => ensureClaudeJson(stateDir, (l) => logs.push(l));
/**
 * Runs as guest root after dropping the guest's caches: virtiofs keeps names
 * for about a second, and the host has just changed the folder (a cached name
 * would still point at the inode the host moved aside).
 */
const guest = async (script: string) => {
  const r = await vm.sh(`echo 3 > /proc/sys/vm/drop_caches && ${script}`, ROOT);
  expect(r.status, r.stderr.toString()).toBe(0);
  return r.stdout.toString();
};
function expectOutsideUntouched(): void {
  expect(fs.readFileSync(outside, "utf8")).toBe(OUTSIDE_BYTES);
  expect(fs.statSync(outside).mode & 0o777).toBe(0o640);
}

beforeAll(async () => {
  fs.writeFileSync(outside, OUTSIDE_BYTES, { mode: 0o640 });
  ensure();
  const shares: ConfineShare[] = [{ name: "cj", hostPath: path.dirname(file), readOnly: false }];
  vm = await fixture.boot({ shares });
  await guest(`mount -t virtiofs ${SHARE_TAG} /mnt`);
});
afterAll(async () => {
  await fixture.dispose();
  fs.rmSync(outside, { force: true });
  expect(leftoverFixtureState()).toEqual([]);
});

describe("claude.json shared through its own folder (VM-AG-5a)", () => {
  test("the guest sees only claude.json; its writes reach the host file (they persist)", async () => {
    expect(await guest("ls -a /mnt/cj")).toBe(".\n..\nclaude.json\n");
    await guest(`printf '{"hasCompletedOnboarding":true}\\n' > /mnt/cj/claude.json`);
    expect(readClaudeJson(file)).toBe('{"hasCompletedOnboarding":true}\n');
    ensure();
    expect(fs.readFileSync(file, "utf8")).toBe('{"hasCompletedOnboarding":true}\n');
  });

  test("guest root swaps the file for a link to a host file: the host refuses, the host file is unchanged; reclaim on the next launch", async () => {
    await guest(`rm /mnt/cj/claude.json && ln -s ${outside} /mnt/cj/claude.json`);
    expect(fs.lstatSync(file).isSymbolicLink()).toBe(true);
    expect(() => readClaudeJson(file)).toThrow(UnsafeClaudeJsonError);
    expect(() => updateClaudeJson(file, () => "{}\n")).toThrow(/symbolic link/);
    expectOutsideUntouched();
    ensure();
    expect(fs.lstatSync(file).isFile()).toBe(true);
    expect(fs.readFileSync(file, "utf8")).toBe("{}\n");
    expect(fs.readdirSync(path.dirname(file))).toEqual(["claude.json"]);
    expectOutsideUntouched();
  });

  test("guest root makes a hard link: refused; reclaim leaves only a fresh claude.json", async () => {
    await guest("ln /mnt/cj/claude.json /mnt/cj/second");
    expect(fs.lstatSync(file).nlink).toBe(2);
    expect(() => readClaudeJson(file)).toThrow(/hard link/);
    ensure();
    expect(fs.readdirSync(path.dirname(file))).toEqual(["claude.json"]);
    expect(fs.lstatSync(file).nlink).toBe(1);
  });

  test("guest root puts a FIFO in its place: refused at once, never blocking; reclaim replaces it", async () => {
    await guest("rm /mnt/cj/claude.json && mkfifo /mnt/cj/claude.json");
    expect(fs.lstatSync(file).isFIFO()).toBe(true);
    const started = Date.now();
    expect(() => readClaudeJson(file)).toThrow(/a FIFO/);
    expect(() => updateClaudeJson(file, () => "{}\n")).toThrow(UnsafeClaudeJsonError);
    expect(Date.now() - started).toBeLessThan(2000);
    ensure();
    expect(fs.lstatSync(file).isFile()).toBe(true);
    // L1: this launch removed what earlier ones moved aside (a link, two hard-link names), then moved the FIFO aside.
    const left = fs.readdirSync(path.join(stateDir, CLAUDE_JSON_ASIDE_DIR));
    expect(left).toHaveLength(1);
    expect(fs.lstatSync(path.join(stateDir, CLAUDE_JSON_ASIDE_DIR, left[0] as string)).isFIFO()).toBe(true);
    expectOutsideUntouched();
  });

  test("guest root leaves a folder with a link to a host file: moved aside, never walked by a launch; the next launch keeps it for destroy (L1)", async () => {
    await guest(`mkdir /mnt/cj/d && ln -s ${outside} /mnt/cj/d/evil`);
    ensure();
    expect(fs.readdirSync(path.dirname(file))).toEqual(["claude.json"]);
    logs.length = 0;
    ensure();
    const left = fs.readdirSync(path.join(stateDir, CLAUDE_JSON_ASIDE_DIR));
    expect(left).toHaveLength(1);
    expect(fs.readdirSync(path.join(stateDir, CLAUDE_JSON_ASIDE_DIR, left[0] as string))).toEqual(["evil"]);
    expect(logs.join("\n")).toMatch(/`runfree destroy` removes them/);
    expectOutsideUntouched();
  });
});
