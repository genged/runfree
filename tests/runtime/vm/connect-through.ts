// The CONNECT step of the VM live suite's and the proxy VM bench's test
// "agent" (projectd-live.ts): send `CONNECT authority`, read the proxy's
// answer head. On a host-service tunnel the upstream may speak first, so
// the read that ends the head can carry the first tunnel bytes as well.

import type net from "node:net";
import type tls from "node:tls";

export function readHead(socket: net.Socket | tls.TLSSocket): Promise<{ head: string; rest: Buffer }> {
  return new Promise((resolve) => {
    let got = Buffer.alloc(0);
    const onData = (d: Buffer) => {
      got = Buffer.concat([got, d]);
      const end = got.indexOf("\r\n\r\n");
      if (end >= 0) {
        socket.off("data", onData);
        socket.pause();
        resolve({ head: got.subarray(0, end).toString("latin1"), rest: got.subarray(end + 4) });
      }
    };
    socket.on("data", onData);
    socket.once("close", () => resolve({ head: got.toString("latin1"), rest: Buffer.alloc(0) }));
  });
}

export function parseHeaders(head: string): { status?: number; headers: Record<string, string> } {
  const [line, ...rest] = head.split("\r\n");
  const status = /^HTTP\/1\.[01] (\d{3})/.exec(line ?? "")?.[1];
  const headers: Record<string, string> = {};
  for (const h of rest) {
    const i = h.indexOf(":");
    if (i > 0) headers[h.slice(0, i).trim().toLowerCase()] = h.slice(i + 1).trim();
  }
  return { ...(status === undefined ? {} : { status: Number(status) }), headers };
}

/**
 * `CONNECT authority` on an egress stream; the proxy's answer head. Tunnel
 * bytes read with the head go back to the front of the (paused) socket, so
 * the caller's own reader gets every byte after the head.
 */
export async function connectThrough(socket: net.Socket, authority: string): Promise<{ status?: number; headers: Record<string, string>; head: string }> {
  socket.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`);
  const { head, rest } = await readHead(socket);
  if (rest.length > 0) socket.unshift(rest);
  return { ...parseHeaders(head), head };
}
