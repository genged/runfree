// One large HTTP/1.1 upload over an already open TLS connection, as the
// agent makes it on its egress stream (VM runtime spec D38, security rule
// NET-10): the request head, then the body in 1 MiB writes with backpressure,
// then the proxy's answer.
//
//   head ─▶ body chunks ─▶ … ──────────────▶ (whole body sent)
//            │ 413 + FIN from the proxy (an over-limit body is refused
//            ▼  before it is read; the proxy ends its side at once)
//          stop sending, end our half (as curl does) ─▶ close
//
// The egress stream is half-open (VM-MX-4: a FIN ends one direction only),
// so the connection closes only once this side ends its own half too. Every
// listener is attached before the first byte is sent: the proxy's FIN can
// come while the body is still being written.

import type tls from "node:tls";

export type BodyUpload = Readonly<{
  /** The answer's status line, or `(no answer)`. */
  status: string;
  /** Body bytes written before the client stopped. */
  bodySent: number;
  /** Milliseconds from the start: the answer's first byte, the proxy's FIN, the connection's close. */
  answeredMs?: number;
  finMs?: number;
  closedMs?: number;
  /** `fin`: the proxy ended its side; `close`: the connection closed without a FIN; `timeout`: neither came in time. */
  endedBy: "fin" | "close" | "timeout";
  ms: number;
}>;

const MIB = 1024 * 1024;

export async function uploadBody(
  secure: tls.TLSSocket,
  o: Readonly<{ host: string; path?: string; bodyBytes: number; timeoutMs: number }>,
): Promise<BodyUpload> {
  const t0 = performance.now();
  const since = (): number => Math.round(performance.now() - t0);
  let head = "";
  let answeredMs: number | undefined;
  let finMs: number | undefined;
  let closedMs: number | undefined;
  secure.on("data", (d: Buffer) => {
    answeredMs ??= since();
    if (head.length < 64) head += d.toString("latin1", 0, 64);
  });
  const ended = new Promise<"fin" | "close">((resolve) => {
    secure.once("end", () => {
      finMs = since();
      // The proxy is done: nothing more is read, so nothing more is sent.
      secure.end();
      resolve("fin");
    });
    secure.once("close", () => {
      closedMs = since();
      resolve("close");
    });
  });
  const closed = new Promise<void>((resolve) => secure.once("close", () => resolve()));
  secure.write(`POST ${o.path ?? "/upload"} HTTP/1.1\r\nHost: ${o.host}\r\nConnection: close\r\nContent-Type: application/octet-stream\r\nContent-Length: ${o.bodyBytes}\r\n\r\n`);
  const chunk = Buffer.alloc(MIB, 121);
  let bodySent = 0;
  const stopped = () => secure.destroyed || finMs !== undefined || secure.writableEnded;
  while (bodySent < o.bodyBytes && !stopped()) {
    const part = chunk.subarray(0, Math.min(MIB, o.bodyBytes - bodySent));
    bodySent += part.length;
    if (!secure.write(part)) {
      await new Promise<void>((resolve) => {
        const done = (): void => {
          secure.off("drain", done);
          secure.off("end", done);
          secure.off("close", done);
          resolve();
        };
        secure.once("drain", done);
        // The proxy's FIN or a reset: drain may never come.
        secure.once("end", done);
        secure.once("close", done);
      });
    }
  }
  let timer: NodeJS.Timeout | undefined;
  const endedBy = await Promise.race([
    ended,
    new Promise<"timeout">((resolve) => {
      timer = setTimeout(() => resolve("timeout"), o.timeoutMs);
    }),
  ]);
  if (endedBy === "fin") {
    await Promise.race([closed, new Promise<void>((resolve) => setTimeout(resolve, o.timeoutMs))]);
  }
  clearTimeout(timer);
  secure.destroy();
  return Object.freeze({
    status: head.split("\r\n")[0] || "(no answer)",
    bodySent,
    ...(answeredMs === undefined ? {} : { answeredMs }),
    ...(finMs === undefined ? {} : { finMs }),
    ...(closedMs === undefined ? {} : { closedMs }),
    endedBy,
    ms: since(),
  });
}
