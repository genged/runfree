// Proxy process memory for large bodies (VM runtime spec VM-PX-13, O2; plan
// WP7.3), measured on the compiled proxy binary running on the host, where
// its RSS can be read directly: the same binary the proxy VM image carries
// (D25), the same method as the Bun spike (`local/spike-vm-runtime/bun-proxy`),
// so the numbers compare. The in-VM counterpart (guest RAM against the 1 GiB
// cap) is proxy-vm.bench.test.ts.
//
//   client ─CONNECT 127.0.0.1:443─▶ proxy ─TLS (project CA)─ request to a local HTTPS upstream
//     upload: POST <n> MiB, the upstream counts and answers
//     download: GET /big?mb=<n>, the upstream streams
//
// Both a trusted upstream (NODE_EXTRA_CA_CERTS) and an untrusted one are
// measured for one upload size: if the peaks match, the body is buffered
// before the upstream connection, and the in-VM measurement (whose local
// upstream the image's CA bundle does not trust) is valid for peak RSS.
//
// With the 64 MiB request body limit (D38, NET-10) the uploads split: 64 MiB
// is at the limit and must complete (200); 65 MiB and 256 MiB declared are
// refused before any body byte (413); 256 MiB chunked is refused once it
// passes the limit (413). The peaks show what the limit bounds.

import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";

import { afterAll, describe, test } from "vitest";

import { REQUEST_BODY_LIMIT_BYTES } from "../../../../packages/proxy/src/denial.ts";
import {
  createUpstreamCertificate,
  installProxyServerTestFixture,
  openConnectTunnel,
  type RunningProxy,
  startProxy,
  tlsHandshakeOverTunnel,
} from "../../../../packages/proxy/src/server.test-harness.ts";
import { BENCH_DEADLINE_MS, MIB, r1, record, RssSampler, rssMiB, sleep } from "./support.ts";

installProxyServerTestFixture();

const LIMIT_MIB = REQUEST_BODY_LIMIT_BYTES / MIB;

const BENCH = "proxy-memory";
const POLICY = { hosts: ["127.0.0.1"], tokens: {}, writeApproval: "allow" };

type Upstream = { certPath: string; port: number; received: number[]; /** Body bytes `/big` has handed to its sockets so far (all requests). */ sent: () => number; stop(): Promise<void> };

/** Local HTTPS upstream: `/upload` counts a body; `/big?mb=N` streams N MiB. */
async function upstream(): Promise<Upstream> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rfbench-up-"));
  const { certPath, keyPath } = createUpstreamCertificate(dir);
  const chunk = Buffer.alloc(64 * 1024, 120);
  const received: number[] = [];
  let sent = 0;
  const server = https.createServer({ cert: fs.readFileSync(certPath), key: fs.readFileSync(keyPath) }, (req, res) => {
    const u = new URL(req.url ?? "/", "https://x");
    if (u.pathname === "/big") {
      let left = Number(u.searchParams.get("mb")) * MIB;
      res.writeHead(200, { "content-type": "application/octet-stream", "content-length": String(left) });
      const pump = (): void => {
        while (left > 0) {
          left -= chunk.length;
          sent += chunk.length;
          if (!res.write(chunk)) {
            res.once("drain", pump);
            return;
          }
        }
        res.end();
      };
      pump();
      return;
    }
    if (u.pathname === "/upload") {
      let n = 0;
      req.on("data", (d: Buffer) => (n += d.length));
      req.on("end", () => {
        received.push(n);
        res.end(JSON.stringify({ n }));
      });
      return;
    }
    res.setHeader("content-type", "application/json");
    res.end('{"ok":true}');
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  return {
    certPath,
    port: (server.address() as { port: number }).port,
    received,
    sent: () => sent,
    stop: () => new Promise((r) => server.close(() => r(undefined))),
  };
}

type Transfer = { ms: number; bytes: number; status: string };

/** One request through the proxy's CONNECT + MITM path, the body streamed in 1 MiB writes (chunked framing when `chunked`). The proxy closes the connection on a 413 mid-body, so writes stop at close. */
async function request(proxyPort: number, upPort: number, o: { path: string; method?: string; bodyBytes?: number; chunked?: boolean }): Promise<Transfer> {
  const t0 = performance.now();
  const tunnel = await openConnectTunnel({ authority: "127.0.0.1:443", proxyPort });
  if (tunnel.head.statusCode !== 200) throw new Error(`CONNECT ${tunnel.head.statusCode}`);
  const s = await tlsHandshakeOverTunnel(tunnel.socket);
  s.on("error", () => {});
  const bodyBytes = o.bodyBytes ?? 0;
  const framing = o.chunked ? ["Transfer-Encoding: chunked"] : [`Content-Length: ${bodyBytes}`];
  s.write(
    [
      `${o.method ?? "GET"} https://127.0.0.1:${upPort}${o.path} HTTP/1.1`,
      `Host: 127.0.0.1:${upPort}`,
      ...(bodyBytes > 0 ? [...framing, "Content-Type: application/octet-stream"] : []),
      "Connection: close",
      "",
      "",
    ].join("\r\n"),
  );
  let bytes = 0;
  let head = "";
  const answered = new Promise<void>((resolve) => {
    s.on("data", (d: Buffer) => {
      if (head.length < 64) head += d.toString("latin1", 0, 64);
      bytes += d.length;
    });
    s.once("end", resolve);
    s.once("close", resolve);
  });
  if (bodyBytes > 0) {
    const chunk = Buffer.alloc(MIB, 121);
    for (let sent = 0; sent < bodyBytes && !s.destroyed; sent += MIB) {
      const part = chunk.subarray(0, Math.min(MIB, bodyBytes - sent));
      const frame = o.chunked ? Buffer.concat([Buffer.from(`${part.length.toString(16)}\r\n`), part, Buffer.from("\r\n")]) : part;
      if (!s.write(frame)) {
        await new Promise<void>((r) => {
          const done = (): void => {
            s.off("drain", done);
            s.off("close", done);
            r();
          };
          s.once("drain", done);
          s.once("close", done);
        });
      }
    }
    if (o.chunked && !s.destroyed) s.write("0\r\n\r\n");
  }
  await answered;
  return { ms: performance.now() - t0, bytes, status: head.split("\r\n")[0] ?? "" };
}

let proxy: RunningProxy | undefined;
let up: Upstream | undefined;

afterAll(async () => {
  await proxy?.stop();
  await up?.stop();
});

async function measure(label: string, run: () => Promise<Transfer[]>): Promise<{ peakMiB: number; transfers: Transfer[] }> {
  const pid = (proxy as RunningProxy & { pid?: number }).pid ?? proxyPid();
  const sampler = new RssSampler([pid], 10);
  const transfers = await run();
  const { peakMiB } = sampler.stop();
  await sleep(2_000);
  const settledMiB = r1(rssMiB(pid));
  record({
    bench: BENCH,
    item: label,
    value: { peakRssMiB: peakMiB[0], settledRssMiB: settledMiB, transfers: transfers.map((t) => ({ s: r1(t.ms / 1000), bytes: t.bytes, status: t.status })) },
    method: "compiled proxy binary on the host; VmRSS sampled every 10 ms during the transfer; settled RSS 2 s after",
  });
  return { peakMiB: peakMiB[0] as number, transfers };
}

/** The proxy server's pid: the harness spawns the binary directly, so it is this process's child listening on the proxy port. */
function proxyPid(): number {
  for (const entry of fs.readdirSync("/proc")) {
    if (!/^\d+$/.test(entry)) continue;
    try {
      const stat = fs.readFileSync(`/proc/${entry}/stat`, "utf8");
      const ppid = Number(stat.slice(stat.lastIndexOf(")") + 2).split(" ")[1]);
      const cmd = fs.readFileSync(`/proc/${entry}/cmdline`, "utf8");
      if (ppid === process.pid && cmd.includes("runfree-proxy-test")) return Number(entry);
    } catch {
      // Gone.
    }
  }
  throw new Error("no proxy child found");
}

/** A fresh proxy (cold heap) trusting the upstream unless `untrusted`. */
async function freshProxy(o: { untrusted?: boolean } = {}): Promise<void> {
  await proxy?.stop();
  proxy = await startProxy({ policy: POLICY, ...(o.untrusted ? {} : { extraEnv: { NODE_EXTRA_CA_CERTS: (up as Upstream).certPath } }) });
  await sleep(1_500);
}

describe("VM-PX-13 large bodies, proxy process on the host, with the request body limit (D38)", () => {
  test(
    "idle; 64 MiB upload at the limit, two concurrent 64 MiB uploads, 65 MiB and 256 MiB declared over the limit (413), 256 MiB chunked (413), two concurrent 256 MiB (413), 256 MiB download, two concurrent 256 MiB downloads; each on a fresh proxy (cold) and in one long-lived proxy (warm); trusted vs untrusted upstream",
    async () => {
      up = await upstream();
      await freshProxy();
      record({ bench: BENCH, item: "proxy idle RSS", value: { rssMiB: r1(rssMiB(proxyPid())) }, method: "VmRSS 1.5 s after the proxy reported listening" });
      const upPort = up.port;
      const upload = (mib: number, chunked = false) => request((proxy as RunningProxy).port, upPort, { path: "/upload", method: "POST", bodyBytes: mib * MIB, chunked });
      const download = (mib: number) => request((proxy as RunningProxy).port, upPort, { path: `/big?mb=${mib}` });
      const expectStatus = (status: string) => (ts: Transfer[], what: string): void => {
        for (const t of ts) if (!t.status.startsWith(`HTTP/1.1 ${status}`)) throw new Error(`${what}: expected ${status}, got: ${t.status || "(no answer)"}`);
      };
      const completed = expectStatus("200");
      const refused = expectStatus("413");
      const scenarios: [string, () => Promise<Transfer[]>, (ts: Transfer[], what: string) => void][] = [
        [`upload ${LIMIT_MIB} MiB (at the limit)`, async () => [await upload(LIMIT_MIB)], completed],
        [`two concurrent ${LIMIT_MIB} MiB uploads (at the limit)`, () => Promise.all([upload(LIMIT_MIB), upload(LIMIT_MIB)]), completed],
        [`upload ${LIMIT_MIB + 1} MiB declared (refused)`, async () => [await upload(LIMIT_MIB + 1)], refused],
        ["upload 256 MiB declared (refused)", async () => [await upload(256)], refused],
        ["upload 256 MiB chunked (refused past the limit)", async () => [await upload(256, true)], refused],
        ["two concurrent 256 MiB chunked uploads (refused past the limit)", () => Promise.all([upload(256, true), upload(256, true)]), refused],
        ["download 256 MiB", async () => [await download(256)], completed],
        ["two concurrent 256 MiB downloads", () => Promise.all([download(256), download(256)]), completed],
        ["one 256 MiB chunked upload (refused) and one 256 MiB download, concurrent", () => Promise.all([upload(256, true), download(256)]), (ts, what) => {
          refused([ts[0] as Transfer], what);
          completed([ts[1] as Transfer], what);
        }],
      ];
      // Cold: a fresh process per scenario, so the peak is the scenario's own,
      // not the heap another transfer left behind.
      for (const [name, run, check] of scenarios) {
        await freshProxy();
        const { transfers } = await measure(`${name} (cold proxy)`, run);
        check(transfers, name);
      }
      // Warm: the same scenarios in order on one long-lived proxy, as the
      // proxy VM's server lives: the heap a transfer leaves raises the next peak.
      await freshProxy();
      for (const [name, run, check] of scenarios) {
        const { transfers } = await measure(`${name} (warm, sequential)`, run);
        check(transfers, name);
      }
      const atLimit = up.received.filter((n) => n === REQUEST_BODY_LIMIT_BYTES).length;
      if (atLimit !== 6 || up.received.length !== 6) throw new Error(`the upstream saw ${up.received.length} bodies, ${atLimit} at the limit; expected exactly the six at-limit uploads: ${up.received.join(",")}`);

      // Untrusted upstream: the proxy VM's image bundle does not trust the
      // in-VM bench's local upstream, so an at-limit upload ends in the
      // proxy's upstream-failure answer. This shows how much of the peak that
      // path reaches (the in-VM number is a lower bound by the difference).
      await freshProxy({ untrusted: true });
      const untrusted = await measure(`upload ${LIMIT_MIB} MiB (cold proxy, untrusted upstream)`, async () => [await upload(LIMIT_MIB)]);
      record({
        bench: BENCH,
        item: "untrusted-upstream share of the at-limit upload peak",
        value: { untrustedStatus: (untrusted.transfers[0] as Transfer).status, untrustedPeakMiB: untrusted.peakMiB },
        method: `same ${LIMIT_MIB} MiB upload against a cold proxy that does not trust the upstream; compare with the cold trusted peak above`,
      });
    },
    BENCH_DEADLINE_MS,
  );
});

// ------------------------------------------------------------ downloads: backpressure and slow readers
//
// A download's peak tells two things apart only with a slow reader: if the
// proxy ignored backpressure it would read the upstream at full speed and
// hold what the client has not read yet ("ahead" below: bytes the upstream
// handed to its sockets minus bytes the client has read, the sum of every
// buffer on the way); if it honours backpressure, "ahead" stays at a few
// socket windows and the upstream waits. RSS then shows whether the proxy
// keeps what it has already forwarded.

/** Bytes every client in the current scenario has read so far. */
const readBytes = { n: 0 };

type Download = Transfer & { stalledAheadMiB?: number; stalledRssMiB?: number };

/**
 * GET /big?mb=<mib> through the proxy's CONNECT + MITM path. `rateMiBs`: the
 * client reads at most that many MiB/s (0: as fast as it can). `stallMs`: the
 * client reads nothing for that long after the first bytes, then goes on.
 */
async function download(proxyPort: number, upPort: number, mib: number, o: { rateMiBs?: number; stallMs?: number; pid?: number; baseline?: number } = {}): Promise<Download> {
  const t0 = performance.now();
  const tunnel = await openConnectTunnel({ authority: "127.0.0.1:443", proxyPort });
  if (tunnel.head.statusCode !== 200) throw new Error(`CONNECT ${tunnel.head.statusCode}`);
  const s = await tlsHandshakeOverTunnel(tunnel.socket);
  s.on("error", () => {});
  s.write(`GET https://127.0.0.1:${upPort}/big?mb=${mib} HTTP/1.1\r\nHost: 127.0.0.1:${upPort}\r\nConnection: close\r\n\r\n`);
  const rate = (o.rateMiBs ?? 0) * MIB;
  let budget = rate > 0 ? rate / 10 : Number.POSITIVE_INFINITY;
  let stalled = false;
  let bytes = 0;
  let head = "";
  const out: Download = { ms: 0, bytes: 0, status: "" };
  const refill = rate > 0 ? setInterval(() => {
    budget = Math.min(budget + rate / 10, rate / 5);
    if (!stalled && budget > 0 && s.isPaused()) s.resume();
  }, 100) : undefined;
  await new Promise<void>((resolve) => {
    s.on("data", (d: Buffer) => {
      if (head.length < 64) head += d.toString("latin1", 0, 64);
      bytes += d.length;
      readBytes.n += d.length;
      budget -= d.length;
      if (o.stallMs !== undefined && out.stalledAheadMiB === undefined && !stalled) {
        stalled = true;
        s.pause();
        setTimeout(() => {
          out.stalledAheadMiB = r1(((up as Upstream).sent() - (o.baseline ?? 0) - readBytes.n) / MIB);
          if (o.pid !== undefined) out.stalledRssMiB = r1(rssMiB(o.pid));
          stalled = false;
          s.resume();
        }, o.stallMs);
        return;
      }
      if (budget <= 0) s.pause();
    });
    s.once("end", resolve);
    s.once("close", resolve);
  });
  clearInterval(refill);
  return Object.assign(out, { ms: performance.now() - t0, bytes, status: head.split("\r\n")[0] ?? "" });
}

async function measureDownloads(label: string, run: (pid: number, baseline: number) => Promise<Download[]>, method: string): Promise<void> {
  const pid = proxyPid();
  readBytes.n = 0;
  const baseline = (up as Upstream).sent();
  let maxAhead = 0;
  const ahead = setInterval(() => {
    maxAhead = Math.max(maxAhead, (up as Upstream).sent() - baseline - readBytes.n);
  }, 10);
  const sampler = new RssSampler([pid], 10);
  const transfers = await run(pid, baseline);
  const { peakMiB } = sampler.stop();
  clearInterval(ahead);
  await sleep(2_000);
  record({
    bench: BENCH,
    item: label,
    value: {
      peakRssMiB: peakMiB[0],
      settledRssMiB: r1(rssMiB(pid)),
      maxUpstreamAheadOfClientMiB: r1(maxAhead / MIB),
      transfers: transfers.map((t) => ({
        s: r1(t.ms / 1000),
        mib: r1(t.bytes / MIB),
        status: t.status,
        ...(t.stalledAheadMiB === undefined ? {} : { stalledAheadMiB: t.stalledAheadMiB, stalledRssMiB: t.stalledRssMiB }),
      })),
    },
    method,
  });
  for (const t of transfers) {
    if (!t.status.startsWith("HTTP/1.1 200") || t.bytes < 256 * MIB) throw new Error(`${label}: incomplete download: ${t.status} ${t.bytes}`);
  }
}

describe("VM-PX-13 large downloads, proxy process on the host: concurrency, slow and stalled readers", () => {
  test(
    "four concurrent 256 MiB downloads (1 GiB); one, two and four 256 MiB downloads read at 4 MiB/s; one stalled for 20 s after the first bytes; each on a fresh proxy",
    async () => {
      up ??= await upstream();
      const upPort = up.port;
      const port = (): number => (proxy as RunningProxy).port;
      const fastMethod = "compiled proxy binary on the host, cold; CONNECT + MITM GET of a 256 MiB body from a local trusted HTTPS upstream, read as fast as possible; VmRSS every 10 ms; ahead = upstream bytes written minus client bytes read, sampled every 10 ms";
      const slowMethod = "as above, but the client reads at most 4 MiB/s (pause/resume every 100 ms) while the upstream writes as fast as its socket accepts";
      const slow = (n: number) => (): Promise<Download[]> => Promise.all(Array.from({ length: n }, () => download(port(), upPort, 256, { rateMiBs: 4 })));
      await freshProxy();
      await measureDownloads("four concurrent 256 MiB downloads (cold proxy)", () => Promise.all(Array.from({ length: 4 }, () => download(port(), upPort, 256))), fastMethod);
      for (const n of [1, 2, 4]) {
        await freshProxy();
        await measureDownloads(`${n === 1 ? "one" : n === 2 ? "two concurrent" : "four concurrent"} 256 MiB download${n === 1 ? "" : "s"}, slow reader 4 MiB/s (cold proxy)`, slow(n), slowMethod);
      }
      await freshProxy();
      await measureDownloads(
        "one 256 MiB download, reader stalled 20 s after the first bytes (cold proxy)",
        (pid, baseline) => Promise.all([download(port(), upPort, 256, { stallMs: 20_000, pid, baseline })]),
        "as above; the client reads the first chunk, then nothing for 20 s (stalledAheadMiB: how far the upstream got meanwhile; stalledRssMiB: proxy VmRSS at the end of the stall), then reads at full speed",
      );
    },
    BENCH_DEADLINE_MS,
  );
});
