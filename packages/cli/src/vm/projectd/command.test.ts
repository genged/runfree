import fs from "node:fs";
import net from "node:net";
import path from "node:path";

import { afterEach, beforeEach, expect, test } from "vitest";

import { mkShortTmp } from "../../../../../tests/support/short-tmp.ts";

import { runProjectdCallCommand } from "./command.ts";
import { projectdPaths } from "./state.ts";

// Review L1 (SEC-12): the one-shot `runtime projectd-call` carries a real token
// on its stdin to projectd.sock. It checks the daemon's `vm/` folder before it
// connects, so a loosened or foreign folder with a planted socket gets nothing.

const HASH = "0123456789ab";
let root: string;
let savedState: string | undefined;

beforeEach(() => {
  root = mkShortTmp("rf-pdcall-");
  savedState = process.env.XDG_STATE_HOME;
  process.env.XDG_STATE_HOME = root;
});

afterEach(() => {
  if (savedState === undefined) delete process.env.XDG_STATE_HOME;
  else process.env.XDG_STATE_HOME = savedState;
  fs.rmSync(root, { recursive: true, force: true });
});

test("a vm folder that is not 0700 is refused before the socket is connected", async () => {
  const paths = projectdPaths(HASH);
  fs.mkdirSync(paths.vmDir, { recursive: true, mode: 0o700 });
  fs.chmodSync(paths.vmDir, 0o755);
  let connected = 0;
  const planted = net.createServer((socket) => { connected += 1; socket.destroy(); });
  await new Promise<void>((resolve, reject) => {
    planted.once("error", reject);
    planted.listen(paths.socket, resolve);
  });
  try {
    await expect(runProjectdCallCommand({ project: HASH })).rejects.toThrow(/mode 0755, not 0700/);
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(connected).toBe(0);
  } finally {
    await new Promise((resolve) => planted.close(resolve));
  }
  // Reclaim: the message's chmod makes the folder acceptable again.
  fs.chmodSync(paths.vmDir, 0o700);
  expect(fs.statSync(paths.vmDir).mode & 0o7777).toBe(0o700);
});

test("a link in the vm folder's place is refused and left alone", async () => {
  const paths = projectdPaths(HASH);
  const elsewhere = path.join(root, "elsewhere");
  fs.mkdirSync(elsewhere, { mode: 0o700 });
  fs.mkdirSync(paths.stateDir, { recursive: true });
  fs.symlinkSync(elsewhere, paths.vmDir);
  await expect(runProjectdCallCommand({ project: HASH })).rejects.toThrow(/not a folder/);
  expect(fs.lstatSync(paths.vmDir).isSymbolicLink()).toBe(true);
  expect(fs.readdirSync(elsewhere)).toEqual([]);
});
