import { EventEmitter } from "node:events";

import { describe, expect, test } from "vitest";

import { parseVserportChange, QMP_MAX_LINE_BYTES, QmpEventClient, type QmpSocket } from "./qmp.ts";

class FakeSocket extends EventEmitter {
  written: string[] = [];
  destroyed = false;
  setEncoding(): this {
    return this;
  }
  write(text: string): boolean {
    this.written.push(text);
    return true;
  }
  destroy(): this {
    if (!this.destroyed) {
      this.destroyed = true;
      setImmediate(() => this.emit("close"));
    }
    return this;
  }
  feed(text: string): void {
    this.emit("data", text);
  }
}

function client() {
  const sockets: FakeSocket[] = [];
  const timers: (() => void)[] = [];
  const changes: string[] = [];
  let ready = 0;
  const qmp = new QmpEventClient(
    "/vm/qmp",
    { onPortChange: (id, open) => changes.push(`${id}:${open}`), onReady: () => (ready += 1) },
    {
      connect: () => {
        const s = new FakeSocket();
        sockets.push(s);
        return s as unknown as QmpSocket;
      },
      setTimeout: (fn) => {
        timers.push(fn);
        return { cancel: () => {} };
      },
    },
  );
  return { qmp, sockets, timers, changes, ready: () => ready };
}

const GREETING = '{"QMP": {"version": {}, "capabilities": []}}\n';

describe("VM-MX-10: VSERPORT_CHANGE through QMP", () => {
  test("handshake is the one command; then port changes are reported", () => {
    const c = client();
    c.qmp.start();
    const s = c.sockets[0] as FakeSocket;
    s.feed(GREETING);
    expect(s.written).toEqual(['{"execute":"qmp_capabilities"}\n']);
    s.feed('{"return": {}}\n');
    expect(c.ready()).toBe(1);
    s.feed('{"timestamp": {"seconds": 1, "microseconds": 2}, "event": "VSERPORT_CHANGE", "data": {"open": false, "id": "port-net"}}\n');
    s.feed('{"event": "VSERPORT_CHANGE", "data": {"open": true, "id": "port-net"}}\n{"event":"SHUTDOWN","data":{}}\n');
    expect(c.changes).toEqual(["port-net:false", "port-net:true"]);
    expect(s.written).toHaveLength(1);
  });

  test("anything but the exact event shape is ignored", () => {
    for (const line of ['{"event":"VSERPORT_CHANGE"}', '{"event":"VSERPORT_CHANGE","data":{"id":"x","open":"yes"}}', '{"event":"VSERPORT_CHANGE","data":{"id":"../x","open":true}}', "[]", "nope"]) {
      expect(parseVserportChange(line)).toBeUndefined();
    }
  });

  test("a bad greeting or an endless line drops the connection; it reconnects until closed", async () => {
    const c = client();
    c.qmp.start();
    (c.sockets[0] as FakeSocket).feed("hello\n");
    await new Promise((resolve) => setImmediate(resolve));
    expect(c.timers).toHaveLength(1);
    c.timers[0]?.();
    const second = c.sockets[1] as FakeSocket;
    second.feed(GREETING);
    second.feed('{"return": {}}\n');
    second.feed("x".repeat(QMP_MAX_LINE_BYTES + 1));
    expect(second.destroyed).toBe(true);
    c.qmp.close();
    await new Promise((resolve) => setImmediate(resolve));
    expect(c.timers).toHaveLength(1);
  });
});
