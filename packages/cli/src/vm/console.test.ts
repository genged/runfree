import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, describe, expect, test } from "vitest";

import { BootConsole, CONSOLE_CAP_BYTES, CONSOLE_CAP_MARKER } from "./console.ts";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});
function tmp(): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "rf-console-"));
  dirs.push(d);
  return d;
}

function open(file: string) {
  const ends: string[] = [];
  const c = BootConsole.create(file, (line) => ends.push(line));
  const feed = (...parts: string[]): void => {
    for (const p of parts) c.push(Buffer.from(p, "latin1"));
  };
  return { c, ends, feed };
}

describe("BootConsole boot proof", () => {
  test("first [init] line LOCKED is the proof, even split across chunks and with CRLF", () => {
    const { c, feed } = open(path.join(tmp(), "agent.console"));
    feed("kernel noise\r\n[in", "it] LOC", "KED\r\n");
    expect(c.proof).toBe("locked");
  });

  test("pending until the [init] line is complete", () => {
    const { c, feed } = open(path.join(tmp(), "agent.console"));
    feed("[init] LOCKED");
    expect(c.proof).toBe("pending");
  });

  test("a later [init] LOCKED after a non-lock first [init] line is ignored", () => {
    const { c, feed } = open(path.join(tmp(), "agent.console"));
    feed("[init] LOCK-FAILED insmod missing\n", "[init] LOCKED\n");
    expect(c.proof).toBe("not-locked");
    expect(c.proofLine).toBe("[init] LOCK-FAILED insmod missing");
  });

  test.each(["[init] LOCKED extra", "[init]  LOCKED", "[init] locked", `[init] LOCKED${" ".repeat(5000)}`])("first [init] line %j is not a proof, and ends the search", (line) => {
    const { c, feed } = open(path.join(tmp(), "agent.console"));
    feed(`${line}\n`, "[init] LOCKED\n");
    expect(c.proof).toBe("not-locked");
  });

  test.each([" [init] LOCKED", "x[init] LOCKED", "[init]LOCKED"])("%j is not an [init] line at all", (line) => {
    const { c, feed } = open(path.join(tmp(), "agent.console"));
    feed(`${line}\n`);
    expect(c.proof).toBe("pending");
  });

  test("a stale [init] LOCKED in the previous boot's file is never read; the file is new", () => {
    const file = path.join(tmp(), "agent.console");
    fs.writeFileSync(file, "[init] LOCKED\n");
    const { c, feed } = open(file);
    feed("[init] LOCK-FAILED lockdown\n");
    c.close();
    expect(c.proof).toBe("not-locked");
    expect(fs.readFileSync(file, "latin1")).toBe("[init] LOCK-FAILED lockdown\n");
  });

  test("a symlink planted at the console path is removed, its target untouched", () => {
    const d = tmp();
    const target = path.join(d, "target");
    fs.writeFileSync(target, "keep");
    const file = path.join(d, "agent.console");
    fs.symlinkSync(target, file);
    const { c, feed } = open(file);
    feed("hello\n");
    c.close();
    expect(fs.readFileSync(target, "utf8")).toBe("keep");
    expect(fs.lstatSync(file).isFile()).toBe(true);
  });

  test("an [init] line after the cap is not a proof", () => {
    const { c } = open(path.join(tmp(), "agent.console"));
    c.push(Buffer.alloc(CONSOLE_CAP_BYTES, "a"));
    c.push(Buffer.from("\n[init] LOCKED\n"));
    expect(c.proof).toBe("pending");
  });
});

describe("BootConsole cap", () => {
  test("writes at most 4 MiB, then one marker, and drops the rest", () => {
    const file = path.join(tmp(), "agent.console");
    const { c } = open(file);
    c.push(Buffer.alloc(CONSOLE_CAP_BYTES - 10, "a"));
    c.push(Buffer.alloc(100, "b"));
    c.push(Buffer.alloc(1000, "z"));
    c.close();
    const out = fs.readFileSync(file, "latin1");
    expect(out.length).toBe(CONSOLE_CAP_BYTES + CONSOLE_CAP_MARKER.length);
    expect(out.slice(-(10 + CONSOLE_CAP_MARKER.length))).toBe(`${"b".repeat(10)}${CONSOLE_CAP_MARKER}`);
    expect(out.includes("z")).toBe(false);
    expect(c.capReached).toBe(true);
  });
});

describe("BootConsole guest end", () => {
  test.each([
    "sysrq: Resetting",
    "reboot: Restarting system",
    "reboot: Power down",
    "reboot: System halted",
    "Kernel panic - not syncing: Attempted to kill init!",
  ])("%j fires once", (line) => {
    const { ends, feed } = open(path.join(tmp(), "agent.console"));
    feed(`[    1.0] ${line.slice(0, 5)}`, `${line.slice(5)}\n`, `${line}\n`);
    expect(ends).toHaveLength(1);
  });

  test("still seen after the cap is reached", () => {
    const { c, ends } = open(path.join(tmp(), "agent.console"));
    c.push(Buffer.alloc(CONSOLE_CAP_BYTES + 10, "a"));
    c.push(Buffer.from("\nreboot: Power down\n"));
    expect(ends).toEqual(["reboot: Power down"]);
  });

  test("ordinary output does not fire", () => {
    const { ends, feed } = open(path.join(tmp(), "agent.console"));
    feed("[init] LOCKED\nreboot requested by user? no\n");
    expect(ends).toEqual([]);
  });
});

describe("BootConsole second boot (VZ reboots a reset guest in place)", () => {
  const SECOND = "[init] (a second [init] line after the boot proof)";

  test("one boot: the proof line and ordinary output after it do not fire", () => {
    const { c, ends, feed } = open(path.join(tmp(), "agent.console"));
    feed("kernel noise\r\n[init] LOCKED\r\n", "image output\r\n not [init] at line start\r\n[init]no space\n", "x[init] mid-line\n");
    expect(c.proof).toBe("locked");
    expect(ends).toEqual([]);
  });

  test("a silent reset boots again: the second [init] line fires once, split across chunks, in the proof's chunk or later", () => {
    for (const parts of [
      ["[init] LOCKED\r\n[init] LOCKED\r\n"],
      ["[init] LOCKED\n", "boot noise\r\n[in", "it", "] LOCKED\n", "[init] LOCKED\n"],
      ["[init] LOCKED\n[in", "it] LOCK-FAILED proc\n"],
    ]) {
      const { ends, feed } = open(path.join(tmp(), "agent.console"));
      feed(...parts);
      expect(ends).toEqual([SECOND]);
    }
  });

  test("BOOT-FAILED after the proof (the initramfs's own reset) ends the VM at once", () => {
    const { c, ends, feed } = open(path.join(tmp(), "agent.console"));
    feed("[init] LOCKED\n[init] BOOT-FAILED mount root\n");
    expect(c.proof).toBe("locked");
    expect(ends).toEqual([SECOND]);
  });

  test("a second boot after a failed first proof fires too", () => {
    const { c, ends, feed } = open(path.join(tmp(), "agent.console"));
    feed("[init] LOCK-FAILED proc\n[init] LOCKED\n");
    expect(c.proof).toBe("not-locked");
    expect(ends).toEqual([SECOND]);
  });

  test("still seen after the cap is reached", () => {
    const { c, ends, feed } = open(path.join(tmp(), "agent.console"));
    feed("[init] LOCKED\n");
    c.push(Buffer.alloc(CONSOLE_CAP_BYTES + 10, "a"));
    c.push(Buffer.from("\n[init] LOCKED\n"));
    expect(ends).toEqual([SECOND]);
  });

  test("the proof line reached in the chunk that hits the cap: the rest of that chunk is watched", () => {
    const { c, ends } = open(path.join(tmp(), "agent.console"));
    c.push(Buffer.alloc(CONSOLE_CAP_BYTES - 20, "a"));
    c.push(Buffer.from(`\n[init] LOCKED\n${"b".repeat(40)}\n[init] LOCKED\n`, "latin1"));
    expect(c.proof).toBe("locked");
    expect(ends).toEqual([SECOND]);
  });

  test("an end line and a second boot fire only once in all", () => {
    const { ends, feed } = open(path.join(tmp(), "agent.console"));
    feed("[init] LOCKED\nKernel panic - not syncing: x\n[init] LOCKED\n");
    expect(ends).toEqual(["Kernel panic - not syncing"]);
  });
});
