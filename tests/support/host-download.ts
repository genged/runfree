// A host-side download for the live host-service tail checks (Docker and VM
// suites): a deterministic body sent as one HTTP/1.1 response, after which
// the host side closes at once. Every relay between the host and the agent
// then sees its upstream close while bytes are still queued toward a slow
// reader: the case where a relay that destroys instead of draining drops the
// tail. The agent reads with curl at a fixed rate and reports the size and
// SHA-256 it got; the test compares both with the host's.
//
// The serving code is a JavaScript snippet, so the host server can run in a
// child process (the live suites block their own event loop in `spawnSync`)
// and the test process computes the expected digest from the same code.

import childProcess from "node:child_process";
import { createRequire } from "node:module";
import vm from "node:vm";

/** Defines `serveDownload(socket, total)` and `downloadDigest(total)`; needs `require`. */
export const HOST_DOWNLOAD_SNIPPET = `
const rfCrypto = require("node:crypto");
const RF_DOWNLOAD_CHUNK = 64 * 1024 + 5;
// Chunk i is sha256("rf-download-" + i) repeated: a lost, repeated or
// reordered chunk changes the digest.
const downloadChunk = (index, length) => {
  const seed = rfCrypto.createHash("sha256").update("rf-download-" + index).digest();
  const out = Buffer.alloc(length);
  for (let at = 0; at < length; at += seed.length) seed.copy(out, at, 0, Math.min(seed.length, length - at));
  return out;
};
const downloadDigest = (total) => {
  const hash = rfCrypto.createHash("sha256");
  for (let index = 0, sent = 0; sent < total; index += 1) {
    const length = Math.min(RF_DOWNLOAD_CHUNK, total - sent);
    hash.update(downloadChunk(index, length));
    sent += length;
  }
  return hash.digest("hex");
};
// One whole response with backpressure, then this side closes at once.
const serveDownload = (socket, total) => {
  socket.write("HTTP/1.1 200 OK\\r\\nContent-Type: application/octet-stream\\r\\nContent-Length: " + total + "\\r\\nConnection: close\\r\\n\\r\\n");
  let index = 0;
  let sent = 0;
  const pump = () => {
    while (sent < total && !socket.destroyed) {
      const length = Math.min(RF_DOWNLOAD_CHUNK, total - sent);
      const chunk = downloadChunk(index, length);
      index += 1;
      sent += length;
      if (!socket.write(chunk)) {
        socket.once("drain", pump);
        return;
      }
    }
    socket.end();
  };
  pump();
};
`;

/** The request path that asks for `total` bytes. */
export function downloadPath(total: number): string {
  return `/rf-download/${total}`;
}

/** The SHA-256 (hex) of the `total`-byte body `serveDownload` sends. */
export function hostDownloadDigest(total: number): string {
  const context = vm.createContext({ require: createRequire(import.meta.url), Buffer });
  return (vm.runInContext(`${HOST_DOWNLOAD_SNIPPET}\ndownloadDigest`, context) as (n: number) => string)(total);
}

/** A standalone server: answers `GET /rf-download/<n>` on 127.0.0.1:<port>; prints `{"port":P}` once listening. */
const HOST_DOWNLOAD_SERVER_PROGRAM = `${HOST_DOWNLOAD_SNIPPET}
const net = require("node:net");
const server = net.createServer((socket) => {
  socket.on("error", () => {});
  let head = "";
  const onData = (chunk) => {
    head += chunk.toString("latin1");
    if (!head.includes("\\r\\n\\r\\n")) return;
    socket.off("data", onData);
    const match = /^GET \\/rf-download\\/(\\d+) /.exec(head);
    if (!match) {
      socket.end("HTTP/1.1 404 Not Found\\r\\nContent-Length: 0\\r\\nConnection: close\\r\\n\\r\\n");
      return;
    }
    socket.resume();
    serveDownload(socket, Number(match[1]));
  };
  socket.on("data", onData);
});
server.listen(0, "127.0.0.1", () => process.stdout.write(JSON.stringify({ port: server.address().port }) + "\\n"));
`;

export type HostDownloadServer = Readonly<{ port: number; stop(): void }>;

/** Starts the standalone download server in a child process. */
export async function startHostDownloadServer(): Promise<HostDownloadServer> {
  const child = childProcess.spawn(process.execPath, ["-e", HOST_DOWNLOAD_SERVER_PROGRAM], { stdio: ["ignore", "pipe", "pipe"] });
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (chunk) => {
    stdout += String(chunk);
  });
  child.stderr.on("data", (chunk) => {
    stderr = (stderr + String(chunk)).slice(-4096);
  });
  const deadline = Date.now() + 10_000;
  while (!stdout.includes("\n")) {
    if (child.exitCode !== null || Date.now() >= deadline) {
      child.kill("SIGKILL");
      throw new Error(`the host download server did not start: ${stderr}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  const { port } = JSON.parse(stdout.split("\n")[0] as string) as { port: number };
  return Object.freeze({ port, stop: () => child.kill("SIGKILL") });
}

/**
 * A shell line for the agent: downloads `total` bytes from 127.0.0.1:<port>
 * past any proxy, read at `rate` (curl `--limit-rate`), and prints
 * `<label>: size=<bytes> code=<http> rc=<curl exit> sha=<hex>`.
 */
export function downloadProbeLine(label: string, port: number, total: number, rate = "8M"): string {
  const file = `/tmp/${label}.bin`;
  return [
    `rm -f ${file}`,
    `w=$(curl --noproxy '*' -sS --limit-rate ${rate} -o ${file} -w 'size=%{size_download} code=%{http_code}' http://127.0.0.1:${port}${downloadPath(total)}); rc=$?`,
    `echo "${label}: $w rc=$rc sha=$(sha256sum ${file} 2>/dev/null | cut -d' ' -f1)"`,
    `rm -f ${file}`,
  ].join("; ");
}

/** The probe's verdict line for `label`, or a placeholder that names what was printed. */
export function downloadProbeResult(text: string, label: string): string {
  return new RegExp(`^${label}: .*$`, "m").exec(text)?.[0] ?? `(no ${label} line in: ${text.slice(-2000)})`;
}

/** The verdict line a whole download prints. */
export function wholeDownloadLine(label: string, total: number): string {
  return `${label}: size=${total} code=200 rc=0 sha=${hostDownloadDigest(total)}`;
}

/**
 * The tail check's downloads, run at once: one tail loss is a race (the
 * relay's own queue when the upstream end is read), so several readers at
 * different rates make it likely on every run. "0" is curl's "no limit".
 */
export const TAIL_CHECK_RATES: readonly string[] = ["4M", "4M", "4M", "4M", "2M", "0"];

/** A shell script running one `downloadProbeLine` per rate concurrently; labels are `download<i>`. */
export function concurrentDownloadProbe(port: number, total: number, rates: readonly string[] = TAIL_CHECK_RATES): string {
  return `${rates.map((rate, i) => `( ${downloadProbeLine(`download${i}`, port, total, rate)} ) &`).join("\n")}\nwait\n`;
}

/** Every verdict line of `concurrentDownloadProbe`, in order. */
export function concurrentDownloadResults(text: string, rates: readonly string[] = TAIL_CHECK_RATES): string[] {
  return rates.map((_, i) => downloadProbeResult(text, `download${i}`));
}

/** What `concurrentDownloadResults` gives when every download is whole. */
export function wholeConcurrentDownloads(total: number, rates: readonly string[] = TAIL_CHECK_RATES): string[] {
  return rates.map((_, i) => wholeDownloadLine(`download${i}`, total));
}
