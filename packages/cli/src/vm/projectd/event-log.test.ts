import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, describe, expect, test } from "vitest";

import { PROXY_EVENT_MAX_LINE_BYTES } from "@runfree/runtime-contracts/vm-control";

import { ProxyEventLog, readEventLog, readEventLogResult } from "./event-log.ts";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

function logAt(cap?: number) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rf-events-"));
  dirs.push(dir);
  let t = Date.parse("2026-11-23T10:00:00.000Z");
  const file = path.join(dir, "proxy-events.log");
  const log = new ProxyEventLog(file, { ...(cap ? { cap } : {}), clock: {
      now: () => {
        t += 1000;
        return new Date(t);
      },
    },
  });
  return { file, log };
}

describe("VM-PX-8: proxy lines only, host-stamped, joined across reads", () => {
  test("kernel and init lines stay out; a line split across chunks is one event", () => {
    const { file, log } = logAt();
    log.push(Buffer.from("[init] LOCKED\r\n[    0.1] kernel says hi\n[proxy] vm-entry: control"));
    log.push(Buffer.from(" receiver ready\r\n[proxy] {\"event\":\"x\"}\n"));
    log.close();
    expect(fs.readFileSync(file, "utf8")).toBe(
      "2026-11-23T10:00:01.000Z vm-entry: control receiver ready\n2026-11-23T10:00:02.000Z {\"event\":\"x\"}\n",
    );
  });

  test("escape sequences are replaced; UTF-8 survives", () => {
    const { file, log } = logAt();
    log.push(Buffer.from("[proxy] \u001b]0;pwned\u0007 héllo \u009b2J\n"));
    log.close();
    expect(fs.readFileSync(file, "utf8")).toContain(" ?]0;pwned? héllo ?2J\n");
  });

  test("an endless line is cut once; host memory stays bounded; the next line is whole", () => {
    const { file, log } = logAt();
    const huge = Buffer.alloc(PROXY_EVENT_MAX_LINE_BYTES, 0x61);
    log.push(Buffer.from("[proxy] "));
    for (let i = 0; i < 4; i += 1) log.push(huge);
    log.push(Buffer.from("tail\n[proxy] next\n"));
    log.close();
    const lines = fs.readFileSync(file, "utf8").trimEnd().split("\n");
    expect(lines).toHaveLength(2);
    expect(lines[0]).toContain("[line cut]");
    expect(lines[1]).toMatch(/ next$/);
  });

  test("two capped files; the reader filters by time, text and tail", () => {
    const { file, log } = logAt(200);
    for (let i = 0; i < 12; i += 1) log.push(Buffer.from(`[proxy] event ${i} ${i % 2 === 0 ? "even" : "odd"}\n`));
    log.close();
    expect(fs.statSync(file).size).toBeLessThanOrEqual(200);
    expect(fs.existsSync(`${file}.1`)).toBe(true);
    const all = readEventLog(file);
    expect(all.at(-1)).toMatch(/event 11 odd$/);
    expect(readEventLog(file, { tail: 2 })).toEqual(all.slice(-2));
    expect(readEventLog(file, { match: " odd" }).every((l) => l.endsWith("odd"))).toBe(true);
    expect(readEventLog(file, { since: "2026-11-23T10:00:12.000Z" })).toEqual([all.at(-1)]);
  });
});

describe("readEventLogResult: complete only when no line from after `since` can have been dropped (review M2)", () => {
  test("a log that never rotated is complete, even when it starts after `since` (a daemon started during the run)", () => {
    const { file, log } = logAt();
    log.push(Buffer.from("[proxy] a\n[proxy] b\n"));
    log.close();
    expect(readEventLogResult(file, { since: "2026-11-23T09:00:00.000Z" })).toMatchObject({ complete: true });
  });

  test("rotation during a run: the oldest retained line is after `since`, so the answer is not complete", () => {
    const { file, log } = logAt(200);
    for (let i = 0; i < 30; i += 1) log.push(Buffer.from(`[proxy] event ${i}\n`));
    log.close();
    expect(readEventLogResult(file, { since: "2026-11-23T10:00:01.000Z" }).complete).toBe(false);
    // A `since` inside what is still retained: complete.
    const all = readEventLog(file);
    const oldest = (all[0] as string).slice(0, (all[0] as string).indexOf(" "));
    expect(readEventLogResult(file, { since: oldest }).complete).toBe(true);
  });
});
