// Ingress into agent VMs, live (VM runtime spec §14 ingress rows, §7
// `ingress`, VM-EX-6, MCP-6, VM-T-1 `ingress`, VM-T-2; plan WP5.2).
//
//   test (host client, browser, VNC client)
//     ─▶ listenIngress 127.0.0.1:H ─▶ projectd openStream ingress {key, port}
//     ─▶ agent VM rf.ctl ingress stream, line "P" ─▶ vsockbridge ─▶ guest 127.0.0.1:P
//
// Production code end to end: the real projectd with its real proxy VM,
// dialer, host services and agent VMs (fixture image), the CLI side's
// `runVmSession` and `packages/cli/src/vm/ingress.ts`. Test-only pieces:
//
//   - guest servers are Runfree's busybox (`httpd`, `nc -e` scripts): the
//     fixture image has no agent CLI;
//   - VNC: a stand-in `x11vnc` on the session PATH speaks the RFB 3.8 version
//     exchange and security list (no X server or VNC client is installed);
//   - MCP OAuth: a local test authorization server on the host (placeholder
//     client id, PKCE S256, placeholder tokens). The guest client is a busybox
//     script that reads the session's port file (as `claude-runfree.sh` does),
//     waits on its own loopback for the callback, and redeems the code at the
//     server's token endpoint through the real proxy VM as an approved host
//     service. The test is the browser: it follows the authorize redirect to
//     `localhost:P` on the host. Proxy-side OAuth mediation (MCP-7..11) is the
//     shipped proxy's and is not re-tested here.

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { captureExec, type ExecRequest } from "../../../packages/cli/src/vm/exec-client.ts";
import { type IngressListener, listenIngress, projectdIngressOpener, resolveIngressSession, startVncServer, VNC_LISTENING_SCRIPT } from "../../../packages/cli/src/vm/ingress.ts";
import { connectProjectd, type ProjectdConnection } from "../../../packages/cli/src/vm/projectd/client.ts";
import { GUEST_BUSYBOX, leftoverFixtureState, makeAgentImage, processesMentioning, waitFor, waitForAsync } from "./fixture.ts";
import { type LiveClient, liveClient, LiveProject, LIVE_BUILD } from "./projectd-live.ts";
import { prepareSessionProject, sessionBody, startLiveSession } from "./session-run-live.ts";

const B = GUEST_BUSYBOX;
const SESSION_PATH = `/tmp/bin:/bin`;
const OAUTH_CLIENT_ID = "runfree-test-client";
/** A host port the stand-in registry says another project approved as a host service. */
const REGISTERED_PORT = 45_432;

// ------------------------------------------------------------ host helpers

async function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const s = net.createServer().listen(0, "127.0.0.1", () => {
      const port = (s.address() as net.AddressInfo).port;
      s.close(() => resolve(port));
    });
  });
}

/** One plain HTTP GET on 127.0.0.1:port; the body, or "closed" when the connection ends with no answer. */
async function get(port: number, pathname = "/"): Promise<string> {
  return new Promise((resolve) => {
    const req = http.get({ host: "127.0.0.1", port, path: pathname, agent: false }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => resolve(Buffer.concat(chunks).toString("latin1")));
      res.on("error", () => resolve("closed"));
    });
    req.on("error", () => resolve("closed"));
    req.setTimeout(20_000, () => req.destroy());
  });
}

async function refused(host: string, port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const c = net.connect({ host, port });
    c.once("connect", () => {
      c.destroy();
      resolve(false);
    });
    c.once("error", () => resolve(true));
  });
}

/** A local OAuth 2.0 authorization server: authorization code + PKCE S256, placeholder values only. */
class TestOAuthServer {
  readonly issued = new Map<string, { challenge: string; redirectUri: string; used: boolean }>();
  readonly tokens: string[] = [];
  readonly redeemed: { ok: boolean; why?: string }[] = [];
  port = 0;
  readonly #server = http.createServer((req, res) => this.#handle(req, res));

  async start(): Promise<this> {
    await new Promise<void>((resolve) => this.#server.listen(0, "127.0.0.1", resolve));
    this.port = (this.#server.address() as net.AddressInfo).port;
    return this;
  }

  close(): void {
    this.#server.closeAllConnections();
    this.#server.close();
  }

  #handle(req: http.IncomingMessage, res: http.ServerResponse): void {
    const url = new URL(req.url ?? "/", "http://oauth.test");
    if (req.method === "GET" && url.pathname === "/authorize") {
      const q = url.searchParams;
      const redirectUri = q.get("redirect_uri") ?? "";
      if (q.get("response_type") !== "code" || q.get("client_id") !== OAUTH_CLIENT_ID || q.get("code_challenge_method") !== "S256" || !/^http:\/\/localhost:\d+\/callback$/.test(redirectUri)) {
        res.writeHead(400).end("bad authorize request");
        return;
      }
      const code = `rftest-code-${crypto.randomBytes(12).toString("hex")}`;
      this.issued.set(code, { challenge: q.get("code_challenge") ?? "", redirectUri, used: false });
      res.writeHead(302, { location: `${redirectUri}?code=${code}&state=${encodeURIComponent(q.get("state") ?? "")}` }).end();
      return;
    }
    if (req.method === "POST" && url.pathname === "/token") {
      let body = "";
      req.on("data", (c: Buffer) => (body += c.toString()));
      req.on("end", () => {
        const f = new URLSearchParams(body);
        const grant = this.issued.get(f.get("code") ?? "");
        const verifier = f.get("code_verifier") ?? "";
        const why =
          f.get("grant_type") !== "authorization_code" ? "grant_type"
          : grant === undefined || grant.used ? "code"
          : f.get("redirect_uri") !== grant.redirectUri ? "redirect_uri"
          : f.get("client_id") !== OAUTH_CLIENT_ID ? "client_id"
          : crypto.createHash("sha256").update(verifier).digest("base64url") !== grant.challenge ? "pkce"
          : undefined;
        if (why !== undefined || grant === undefined) {
          this.redeemed.push({ ok: false, why });
          res.writeHead(400, { "content-type": "application/json", connection: "close" }).end(JSON.stringify({ error: "invalid_grant", why }));
          return;
        }
        grant.used = true;
        const token = `rftest-placeholder-access-${crypto.randomBytes(8).toString("hex")}`;
        this.tokens.push(token);
        this.redeemed.push({ ok: true });
        res.writeHead(200, { "content-type": "application/json", connection: "close" }).end(JSON.stringify({ access_token: token, token_type: "Bearer" }));
      });
      return;
    }
    res.writeHead(404).end();
  }
}

// ------------------------------------------------------------ guest scripts

/** A session entry running `text` (a launch argument may not hold a newline, so the script travels base64-encoded). */
const guestScript = (text: string): string[] => [
  B,
  "sh",
  "-c",
  `${B} echo ${Buffer.from(text).toString("base64")} | ${B} base64 -d > /tmp/entry.sh && exec ${B} sh /tmp/entry.sh`,
];

/** Serves `hello-from-<label>` and a 2 MiB file on the guest's 127.0.0.1:8000 only. */
const httpdEntry = (label: string) =>
  guestScript(
  [
    `B=${B}`,
    "$B mkdir -p /tmp/www",
    `echo hello-from-${label} > /tmp/www/index.html`,
    "$B dd if=/dev/zero of=/tmp/www/big bs=1024 count=2048 2>/dev/null",
    "$B httpd -f -p 127.0.0.1:8000 -h /tmp/www &",
    "until $B nc -w 1 127.0.0.1 8000 </dev/null >/dev/null 2>&1; do $B sleep 0.1; done",
    "echo started",
    "wait",
  ].join("\n"),
  );

/** Stand-in x11vnc: takes today's argv, serves the RFB 3.8 greeting and security list on -rfbport. */
const X11VNC_STAND_IN = `#!${B} sh
port=
while [ $# -gt 0 ]; do [ "$1" = -rfbport ] && port=$2; shift; done
echo "display=$VNC_DISPLAY clipboard=$VNC_CLIPBOARD" > /tmp/x11vnc-seen
exec ${B} nc -ll -p "$port" -e /tmp/bin/rfb
`;
const RFB_STAND_IN = `#!${B} sh
printf 'RFB 003.008\\n'
read -r v
[ "$v" = "RFB 003.008" ] && printf '\\001\\002'
${B} sleep 2
`;

/** The callback handler a guest client runs under `nc -l -e`: records the request line, answers. */
const CALLBACK_HANDLER = (label: string) => `#!${B} sh
read -r line
[ -n "$line" ] || exit 0
echo "$line" >> /tmp/cb-hits
printf 'HTTP/1.0 200 OK\\r\\nContent-Type: text/plain\\r\\nConnection: close\\r\\n\\r\\n${label}\\n'
`;

/**
 * A guest OAuth client (busybox): PKCE S256, the session's callback port from
 * the port file, one callback on its own loopback, then the code redeemed at
 * `oauth.runfree.internal:$AS_PORT/token` through the proxy (CONNECT to the
 * approved host service; retried while the proxy registers the session).
 */
const OAUTH_CLIENT = `
B=${B}
set -u
P=$($B cat /tmp/runfree-mcp-oauth-callback-port)
$B mkdir -p /tmp/bin
$B cat > /tmp/bin/cb <<'EOF'
${CALLBACK_HANDLER("login complete")}EOF
$B chmod 755 /tmp/bin/cb
STATE=$($B head -c 16 /dev/urandom | $B md5sum | $B cut -c1-32)
VERIFIER=$($B head -c 32 /dev/urandom | $B sha256sum | $B cut -c1-64)
CHALLENGE=$(printf %s "$VERIFIER" | $B sha256sum | $B cut -c1-64 | $B xxd -r -p | $B base64 | $B tr '+/' '-_' | $B tr -d '=\\n')
REDIRECT="http://localhost:$P/callback"
REDIRECT_Q="http%3A%2F%2Flocalhost%3A$P%2Fcallback"
echo "authorize http://127.0.0.1:$AS_PORT/authorize?response_type=code&client_id=${OAUTH_CLIENT_ID}&redirect_uri=$REDIRECT_Q&state=$STATE&code_challenge=$CHALLENGE&code_challenge_method=S256"
$B nc -l -p "$P" -e /tmp/bin/cb
LINE=$($B head -1 /tmp/cb-hits)
CODE=$(echo "$LINE" | $B sed -n 's/.*[?&]code=\\([^& ]*\\).*/\\1/p')
GOT_STATE=$(echo "$LINE" | $B sed -n 's/.*[?&]state=\\([^& ]*\\).*/\\1/p')
[ "$GOT_STATE" = "$STATE" ] || { echo "state-mismatch"; exit 3; }
echo callback-ok
BODY="grant_type=authorization_code&code=$CODE&redirect_uri=$REDIRECT_Q&client_id=${OAUTH_CLIENT_ID}&code_verifier=$VERIFIER"
exchange() {
  $B rm -f /tmp/tx /tmp/resp
  $B mkfifo /tmp/tx
  $B nc 127.0.0.1 61080 < /tmp/tx > /tmp/resp &
  pid=$!
  exec 3>/tmp/tx
  printf 'CONNECT oauth.runfree.internal:%s HTTP/1.1\\r\\nHost: oauth.runfree.internal:%s\\r\\n\\r\\n' "$AS_PORT" "$AS_PORT" >&3
  i=0
  while [ $i -lt 50 ] && ! $B grep -q '^HTTP/1\\.[01] ' /tmp/resp 2>/dev/null; do i=$((i+1)); $B sleep 0.1; done
  if ! $B head -1 /tmp/resp | $B grep -q '^HTTP/1\\.[01] 200'; then exec 3>&-; kill $pid 2>/dev/null; wait $pid; return 1; fi
  printf 'POST /token HTTP/1.1\\r\\nHost: oauth.runfree.internal:%s\\r\\nContent-Type: application/x-www-form-urlencoded\\r\\nContent-Length: %s\\r\\nConnection: close\\r\\n\\r\\n%s' "$AS_PORT" "\${#BODY}" "$BODY" >&3
  i=0
  while [ $i -lt 100 ] && ! $B grep -q 'access_token\\|invalid_grant' /tmp/resp 2>/dev/null; do i=$((i+1)); $B sleep 0.1; done
  exec 3>&-
  wait $pid
  $B grep -q access_token /tmp/resp
}
n=0
until exchange; do n=$((n+1)); [ $n -lt 30 ] || { echo "token-failed: $($B head -c 200 /tmp/resp)"; exit 4; }; $B sleep 1; done
echo "token=$($B sed -n 's/.*"access_token":"\\([^"]*\\)".*/\\1/p' /tmp/resp)"
exec $B sleep 600
`;

/** A peer session's own callback listener: any hit on it lands in its /tmp/cb-hits. */
const PEER_CALLBACK = `
B=${B}
P=$($B cat /tmp/runfree-mcp-oauth-callback-port)
$B mkdir -p /tmp/bin
$B cat > /tmp/bin/cb <<'EOF'
${CALLBACK_HANDLER("peer-session")}EOF
$B chmod 755 /tmp/bin/cb
$B touch /tmp/cb-hits
$B nc -ll -p "$P" -e /tmp/bin/cb &
until $B nc -w 1 127.0.0.1 "$P" </dev/null >/dev/null 2>&1; do $B sleep 0.1; done
: > /tmp/cb-hits
echo started
wait
`;

// ------------------------------------------------------------ the project

const project = new LiveProject();
let oauth: TestOAuthServer;
let c: LiveClient;
let image = "";
let shares: ReturnType<typeof prepareSessionProject>["shares"] = [];
let caPem = "";
let n = 0;
const connections: ProjectdConnection[] = [];

async function connect(): Promise<ProjectdConnection> {
  const connection = await connectProjectd(project.paths, LIVE_BUILD);
  if (connection === undefined) throw new Error("no project daemon");
  connections.push(connection);
  return connection;
}

type LiveSession = Awaited<ReturnType<typeof startLiveSession>>;

async function session(args: string[], o: { env?: Record<string, string>; callbackPort?: number } = {}): Promise<LiveSession> {
  n += 1;
  return startLiveSession({
    paths: project.paths,
    build: LIVE_BUILD,
    body: sessionBody(n, shares, image),
    caPem,
    args,
    env: { PATH: SESSION_PATH, HOME: "/home/agent", ...o.env },
    ...(o.callbackPort === undefined ? {} : { callback: { candidates: [o.callbackPort] } }),
  });
}

const agentExec = (s: LiveSession, argv: readonly string[], stdin?: string) =>
  s.exec(argv, { uid: 1000, gid: 1000, env: { PATH: SESSION_PATH, HOME: "/home/agent" }, ...(stdin === undefined ? {} : { stdin }) });

beforeAll(async () => {
  oauth = await new TestOAuthServer().start();
  const policy = { hosts: ["api.example.com"], writeApproval: "allow" as const, hostServices: { oauth: { target: "host-loopback" as const, port: oauth.port } } };
  project.prepare(policy);
  image = path.join(project.root, "image", "agent.ext4");
  fs.mkdirSync(path.dirname(image), { recursive: true, mode: 0o755 });
  makeAgentImage(image, project.root);
  const prepared = prepareSessionProject({ root: project.root, xdg: path.join(project.root, "s"), execPath: project.execPath, image });
  shares = prepared.shares;
  caPem = prepared.caPem;
  await project.start({ policy, realAgents: true, forwardHostPortRefusal: (port) => (port === REGISTERED_PORT ? `port ${port} is already approved as a host service for the project at /other` : undefined) });
  c = await liveClient(project.paths);
  expect(await c.call("setPolicy", { build: LIVE_BUILD })).toMatchObject({ ok: true });
}, 10 * 60_000);

afterAll(async () => {
  for (const x of connections) x.close();
  c?.close();
  oauth?.close();
  await project.stop();
  await waitFor("every helper to be gone", () => processesMentioning(project.root).length === 0);
  fs.rmSync(project.root, { recursive: true, force: true });
  expect(leftoverFixtureState()).toEqual([]);
});

// ------------------------------------------------------------ forward

describe("forward: host 127.0.0.1 → the one live session's loopback", () => {
  let a: LiveSession | undefined;
  let b: LiveSession | undefined;
  let forward: IngressListener | undefined;
  afterAll(async () => {
    await forward?.close();
    await a?.end();
    await b?.end();
  });

  test("reaches a loopback-only guest server; binds 127.0.0.1 only; 2 MiB arrive whole", async () => {
    a = await session(httpdEntry("A"));
    await a.started("started", 180_000);
    const target = await resolveIngressSession(await connect());
    expect(target.key).toBe(a.key());
    const hostPort = await freePort();
    forward = await listenIngress({ hostPort, agentPort: 8000, open: projectdIngressOpener(connect, target.key) });
    expect([forward.host, forward.port]).toEqual(["127.0.0.1", hostPort]);
    expect(await refused("127.0.0.2", hostPort)).toBe(true);
    expect(await get(hostPort)).toBe("hello-from-A\n");
    expect((await get(hostPort, "/big")).length).toBe(2 * 1024 * 1024);
  }, 5 * 60_000);

  test("a second live session: refused as today, naming both; the open forward stays on its own session", async () => {
    b = await session(httpdEntry("B"));
    await b.started("started", 180_000);
    await expect(resolveIngressSession(await connect())).rejects.toThrow(/cannot resolve the agent session: 2 sessions are live \(rf-20261124-000001, rf-20261124-000002\); this operation needs exactly one/);
    expect(await get(forward?.port as number)).toBe("hello-from-A\n");
  }, 5 * 60_000);

  test("its session ends: the forward's connections are closed and never reach the other live session; the rule then names that one", async () => {
    await a?.end();
    a = undefined;
    await waitForAsync("A to leave status", async () => ((await c.call("status")).liveSessions as unknown[]).length === 1);
    expect(await get(forward?.port as number)).toBe("closed");
    const target = await resolveIngressSession(await connect());
    expect(target.key).toBe(b?.key());
    // Reclaim: close frees the host port.
    await forward?.close();
    expect(await refused("127.0.0.1", forward?.port as number)).toBe(true);
  }, 5 * 60_000);
});

// ------------------------------------------------------------ vnc

describe("vnc: x11vnc guest-detached through setsid (D36), a VNC client handshake through a projectd forward", () => {
  let s: LiveSession | undefined;
  afterAll(async () => {
    await s?.end();
  });

  test("starts the server as uid 1000 in its own session; it outlives the exec that started it; the RFB 3.8 greeting reaches host loopback; vnc stop closes only the forward", async () => {
    s = await session([B, "sh", "-c", "echo started; exec /run/rf/busybox sleep 600"]);
    await s.started("started", 180_000);
    const live = s;
    const env = { PATH: SESSION_PATH, HOME: "/home/agent" };
    const vncExec = {
      capture: async (r: ExecRequest) => captureExec(await (await connect()).openStream({ key: live.key(), service: "exec" }), r, { label: "vnc", timeoutMs: 30_000 }),
    };
    // No x11vnc yet: today's refusal, nothing started.
    await expect(startVncServer(vncExec, { agentPort: 5901, display: ":0", password: "", clipboard: false, env })).rejects.toThrow(/x11vnc not found in the agent image/);
    for (const [file, text] of [["/tmp/bin/x11vnc", X11VNC_STAND_IN], ["/tmp/bin/rfb", RFB_STAND_IN]] as const) {
      const w = await agentExec(live, [B, "sh", "-c", `${B} mkdir -p /tmp/bin && ${B} cat > ${file} && ${B} chmod 755 ${file}`], text);
      expect(w.status, w.stderr.toString()).toBe(0);
    }
    expect(await startVncServer(vncExec, { agentPort: 5901, display: ":0", password: "pw123456", clipboard: false, env })).toBe("started");
    const seen = await agentExec(live, [B, "sh", "-c", `${B} cat /tmp/x11vnc-seen; ${B} stat -c %u /tmp/x11vnc-seen`]);
    expect(seen.stdout.toString()).toBe("display=:0 clipboard=0\n1000\n");
    // Guest-detached: the start exec has ended, x11vnc still listens, in a session of its own (not the entry's).
    expect((await agentExec(live, [B, "sh", "-c", VNC_LISTENING_SCRIPT, "listening", "5901"])).status).toBe(0);
    // The session id (stat field 6) of the listener and of the session entry, read from /proc.
    const sid = await agentExec(live, [B, "sh", "-s"], `
for p in /proc/[0-9]*; do
  c=$(${B} tr '\\000' ' ' < "$p/cmdline" 2>/dev/null)
  case "$c" in
    *"nc -ll -p 5901"*) echo "server $(${B} cut -d' ' -f6 "$p/stat")" ;;
    *"sleep 600"*) echo "entry $(${B} cut -d' ' -f6 "$p/stat")" ;;
  esac
done
`);
    const ids = Object.fromEntries(sid.stdout.toString().trim().split("\n").map((l) => l.split(" ") as [string, string]));
    const [serverSession, entrySession] = [ids.server, ids.entry];
    expect(serverSession, sid.stderr.toString()).toMatch(/^[1-9]\d*$/);
    expect(entrySession).toMatch(/^[1-9]\d*$/);
    expect(serverSession).not.toBe(entrySession);
    // Already listening: kept as is.
    expect(await startVncServer(vncExec, { agentPort: 5901, display: ":0", password: "pw123456", clipboard: false, env })).toBe("running");

    // The forward: projectd holds the 127.0.0.1 listener (D36).
    const hostPort = await freePort();
    const opened = await c.call("forward", { key: live.key(), hostPort, guestPort: 5901, purpose: "vnc" });
    expect(opened).toMatchObject({ ok: true, forward: { hostPort, guestPort: 5901, key: live.key(), purpose: "vnc" } });
    expect(await refused("127.0.0.2", hostPort)).toBe(true);
    const handshake = await new Promise<{ greeting: string; security: number[] }>((resolve, reject) => {
      const client = net.connect(hostPort, "127.0.0.1");
      let buf = Buffer.alloc(0);
      let greeting = "";
      client.on("data", (d: Buffer) => {
        buf = Buffer.concat([buf, d]);
        if (greeting === "" && buf.length >= 12) {
          greeting = buf.subarray(0, 12).toString("latin1");
          buf = buf.subarray(12);
          client.write("RFB 003.008\n");
        }
        if (greeting !== "" && buf.length >= 2) {
          client.destroy();
          resolve({ greeting, security: [...buf.subarray(0, 2)] });
        }
      });
      client.on("error", reject);
      setTimeout(() => reject(new Error(`no RFB handshake: ${JSON.stringify(greeting)} ${buf.toString("hex")}`)), 20_000);
    });
    // RFB 3.8: version, then one security type, 2 (VNC authentication).
    expect(handshake).toEqual({ greeting: "RFB 003.008\n", security: [1, 2] });

    // `vnc stop`: the forward closes; x11vnc keeps listening in the VM.
    expect(await c.call("unforward", { purpose: "vnc" })).toEqual({ ok: true, closed: [hostPort] });
    expect(await refused("127.0.0.1", hostPort)).toBe(true);
    expect((await agentExec(live, [B, "sh", "-c", VNC_LISTENING_SCRIPT, "listening", "5901"])).status).toBe(0);
  }, 5 * 60_000);
});

describe("projectd forward ops (D36): the daemon holds the 127.0.0.1 listener", () => {
  let s: LiveSession | undefined;
  afterAll(async () => {
    await s?.end();
  });

  test("a registered host-service port is refused before the bind; a forward reaches the session's loopback, binds 127.0.0.1 only, is listed, and ends with its session", async () => {
    s = await session(httpdEntry("F"));
    await s.started("started", 180_000);
    const key = s.key();
    // Refused before the bind: nothing listens on that host port afterwards.
    expect(await c.call("forward", { key, hostPort: REGISTERED_PORT, guestPort: 8000, purpose: "port" })).toMatchObject({ ok: false, code: "port-refused" });
    expect(await refused("127.0.0.1", REGISTERED_PORT)).toBe(true);
    const hostPort = await freePort();
    expect(await c.call("forward", { key, hostPort, guestPort: 8000, purpose: "port" })).toMatchObject({ ok: true });
    expect(await refused("127.0.0.2", hostPort)).toBe(true);
    expect(await get(hostPort)).toBe("hello-from-F\n");
    expect(await c.call("listForwards", { purpose: "port" })).toMatchObject({ ok: true, forwards: [{ hostPort, guestPort: 8000, key, purpose: "port" }] });
    expect(((await c.call("status")).forwards as unknown[]).length).toBe(1);
    // The session ends: its forward goes with it, and the host port is free.
    await s.end();
    s = undefined;
    await waitForAsync("the forward to close", async () => (((await c.call("listForwards", {})).forwards as unknown[]) ?? []).length === 0);
    expect(await refused("127.0.0.1", hostPort)).toBe(true);
  }, 5 * 60_000);
});

// ------------------------------------------------------------ MCP OAuth login

describe("MCP OAuth login: the callback through ingress, no in-session bridge (VM-T-2, MCP-6)", () => {
  let client: LiveSession | undefined;
  let peer: LiveSession | undefined;
  afterAll(async () => {
    await client?.end();
    await peer?.end();
  });

  test("a full authorization-code + PKCE login; the callback reaches only its own session, and its route is gone with it", async () => {
    const [clientPort, peerPort] = [await freePort(), await freePort()];
    peer = await session(guestScript(PEER_CALLBACK), { callbackPort: peerPort });
    await peer.started("started", 180_000);
    client = await session(guestScript(OAUTH_CLIENT), { callbackPort: clientPort, env: { AS_PORT: String(oauth.port) } });
    await client.started("authorize ", 180_000);
    // Each session's port file names its own host port (set before its entry ran).
    expect((await agentExec(client, [B, "cat", "/tmp/runfree-mcp-oauth-callback-port"])).stdout.toString()).toBe(`${clientPort}\n`);
    expect((await agentExec(peer, [B, "cat", "/tmp/runfree-mcp-oauth-callback-port"])).stdout.toString()).toBe(`${peerPort}\n`);

    // The browser: authorize, then follow the redirect to localhost:P (127.0.0.1 on this host).
    const authorize = /authorize (\S+)/.exec(client.stdout.text())?.[1] as string;
    const redirect = await fetch(authorize, { redirect: "manual" });
    expect(redirect.status).toBe(302);
    const location = new URL(redirect.headers.get("location") as string);
    expect(`${location.hostname}:${location.port}${location.pathname}`).toBe(`localhost:${clientPort}/callback`);
    expect(await get(clientPort, `${location.pathname}${location.search}`)).toBe("login complete\n");

    // The client checked state and redeemed the code through the proxy VM's host service.
    await client.started("token=", 120_000);
    expect(client.stdout.text()).toContain("callback-ok");
    const token = /token=(\S+)/.exec(client.stdout.text())?.[1];
    expect(oauth.redeemed).toEqual([{ ok: true }]);
    expect(token).toBe(oauth.tokens[0]);

    // MCP-6: the peer's listener saw nothing; its own port reaches it alone.
    expect((await agentExec(peer, [B, "cat", "/tmp/cb-hits"])).stdout.toString()).toBe("");
    expect(await get(peerPort, "/callback?code=peer&state=x")).toBe("peer-session\n");
    expect((await agentExec(peer, [B, "cat", "/tmp/cb-hits"])).stdout.toString()).toMatch(/^GET \/callback\?code=peer&state=x HTTP/);
    expect((await agentExec(client, [B, "cat", "/tmp/cb-hits"])).stdout.toString().split("\n").filter(Boolean)).toHaveLength(1);

    // The client session ends: its callback port is refused on the host (never routed to the live peer).
    await client.end();
    client = undefined;
    expect(await refused("127.0.0.1", clientPort)).toBe(true);
    expect((await agentExec(peer, [B, "cat", "/tmp/cb-hits"])).stdout.toString().split("\n").filter(Boolean)).toHaveLength(1);
  }, 8 * 60_000);
});
