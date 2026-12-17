// The agent-side upload client the VM live suite and the proxy VM bench use
// (body-upload.ts), against a local TLS server that refuses the body the way
// the proxy does after NET-10's 413: the answer, then its own FIN at once,
// then it keeps reading and dropping the body and never closes by itself.
// The client's socket is half-open like the egress stream it stands in for
// (VM-MX-4), so the connection can only close because the client saw the FIN
// and ended its own half: a client that misses the FIN waits for its timer.

import net from "node:net";
import tls from "node:tls";

import { afterEach, expect, test } from "vitest";

import { generateProjectCa } from "../../../packages/cli/src/vm/project-ca.ts";
import { uploadBody } from "./body-upload.ts";

const MIB = 1024 * 1024;
const closers: (() => void)[] = [];

afterEach(() => {
  for (const close of closers.splice(0)) close();
});

/** A server that answers 413 after the head, ends its side, and reads and drops everything after. */
async function refusingServer(): Promise<{ port: number }> {
  const pem = await generateProjectCa();
  const sockets = new Set<tls.TLSSocket>();
  const server = tls.createServer({ key: pem.key, cert: pem.cert, allowHalfOpen: true }, (socket) => {
    sockets.add(socket);
    socket.on("error", () => {});
    let head = "";
    socket.on("data", (d: Buffer) => {
      if (head.includes("\r\n\r\n")) return;
      head += d.toString("latin1");
      if (head.includes("\r\n\r\n")) {
        socket.end("HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\nx-runfree-blocked: request-body-too-large\r\n\r\n");
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  closers.push(() => {
    for (const s of sockets) s.destroy();
    server.close();
  });
  return { port: (server.address() as net.AddressInfo).port };
}

async function halfOpenTls(port: number): Promise<tls.TLSSocket> {
  const raw = net.connect({ host: "127.0.0.1", port, allowHalfOpen: true });
  raw.on("error", () => {});
  const secure = tls.connect({ socket: raw, rejectUnauthorized: false });
  secure.on("error", () => {});
  closers.push(() => raw.destroy());
  await new Promise<void>((resolve, reject) => {
    secure.once("secureConnect", resolve);
    secure.once("error", reject);
  });
  return secure;
}

test("a refused upload on a half-open connection sees the 413, stops at the server's FIN and closes, well before its timer", async () => {
  const server = await refusingServer();
  const timeoutMs = 20_000;
  const result = await uploadBody(await halfOpenTls(server.port), { host: "refuse.test", bodyBytes: 256 * MIB, timeoutMs });

  expect(result.status).toBe("HTTP/1.1 413 Payload Too Large");
  expect(result.endedBy).toBe("fin");
  // The FIN came mid-body and stopped it: not the end of the body, not the timer.
  expect(result.bodySent).toBeLessThan(256 * MIB);
  expect(result.finMs).toBeDefined();
  expect(result.closedMs).toBeDefined();
  expect((result.closedMs ?? Infinity) - (result.finMs ?? 0)).toBeLessThan(timeoutMs / 4);
  expect(result.ms).toBeLessThan(timeoutMs);
});

test("an answer that comes after the whole body still ends by the server's FIN", async () => {
  const pem = await generateProjectCa();
  const server = tls.createServer({ key: pem.key, cert: pem.cert, allowHalfOpen: true }, (socket) => {
    socket.on("error", () => {});
    let got = 0;
    let headDone = false;
    let head = "";
    socket.on("data", (d: Buffer) => {
      if (!headDone) {
        head += d.toString("latin1");
        const at = head.indexOf("\r\n\r\n");
        if (at < 0) return;
        headDone = true;
        got = Buffer.byteLength(head.slice(at + 4), "latin1");
      } else {
        got += d.length;
      }
      if (got >= 3 * MIB) socket.end("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  closers.push(() => server.close());
  const result = await uploadBody(await halfOpenTls((server.address() as net.AddressInfo).port), { host: "at-limit.test", bodyBytes: 3 * MIB, timeoutMs: 20_000 });

  expect(result.status).toBe("HTTP/1.1 502 Bad Gateway");
  expect(result.bodySent).toBe(3 * MIB);
  expect(result.endedBy).toBe("fin");
  expect(result.closedMs).toBeDefined();
});
