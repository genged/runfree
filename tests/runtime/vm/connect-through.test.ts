// connectThrough (connect-through.ts) against a local server that answers
// the CONNECT the way the proxy does on a host-service tunnel whose upstream
// speaks first: the 200 head and the first tunnel bytes in one write, so the
// client's first read holds both. The proxy VM bench's 256 MiB downloads
// came out 32,729 bytes short (one 32 KiB read minus the 39-byte head) when
// the head read dropped what followed the head.

import net from "node:net";

import { afterEach, expect, test } from "vitest";

import { connectThrough } from "./connect-through.ts";

const HEAD = "HTTP/1.1 200 Connection Established\r\n\r\n";
const closers: (() => void)[] = [];

afterEach(() => {
  for (const close of closers.splice(0)) close();
});

/** Answers the CONNECT head with `HEAD + first` in one write, then `more`, then FIN. */
async function server(first: Buffer, more: Buffer): Promise<number> {
  const srv = net.createServer((s) => {
    s.on("error", () => {});
    let got = "";
    s.on("data", (d: Buffer) => {
      got += d.toString("latin1");
      if (!got.includes("\r\n\r\n")) return;
      s.removeAllListeners("data");
      s.write(Buffer.concat([Buffer.from(HEAD, "latin1"), first]));
      s.end(more);
    });
  });
  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
  closers.push(() => srv.close());
  return (srv.address() as net.AddressInfo).port;
}

test("the tunnel bytes that arrive in the same read as the CONNECT answer head reach the caller's reader", async () => {
  const first = Buffer.alloc(32 * 1024 - HEAD.length, 0x61);
  const more = Buffer.alloc(64 * 1024, 0x62);
  const port = await server(first, more);
  const socket = net.connect({ host: "127.0.0.1", port });
  closers.push(() => socket.destroy());
  await new Promise<void>((resolve) => socket.once("connect", resolve));

  const connect = await connectThrough(socket, "bulk.runfree.internal:1");
  expect(connect.status).toBe(200);
  const chunks: Buffer[] = [];
  socket.on("data", (d: Buffer) => chunks.push(d));
  await new Promise<void>((resolve) => {
    socket.once("end", resolve);
    socket.resume();
  });
  const body = Buffer.concat(chunks);
  expect(body.length).toBe(first.length + more.length);
  expect(body.equals(Buffer.concat([first, more]))).toBe(true);
});
