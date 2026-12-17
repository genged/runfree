// Host side of VM ingress (plan WP5.1): the loopback listener, the
// one-live-session rule, the per-session callback (MCP-6) and the VNC server
// bootstrap over exec. Refusals are proved before the bind, the projectd
// open, or the exec that would follow them.

import childProcess from "node:child_process";
import net from "node:net";
import { type Duplex, duplexPair } from "node:stream";

import type { ProjectdLiveSession } from "@runfree/runtime-contracts/projectd-api";
import { describe, expect, test, vi } from "vitest";

import { secondLoopbackIsLocal } from "../../../../tests/support/loopback.ts";

import { SESSION_MCP_CALLBACK_PORT_FILE } from "../runtime/probes.ts";
import type { CapturedExec, ExecRequest } from "./exec-client.ts";
import {
  callbackPortFileRequest,
  chooseIngressSession,
  GUEST_CALLBACK_PORT_FILE,
  INGRESS_BIND_HOST,
  type IngressOpen,
  IngressPortInUse,
  listenIngress,
  projectdIngressOpener,
  resolveIngressSession,
  startSessionCallback,
  startVncServer,
  detachedX11vncRequest,
  X11VNC_SCRIPT,
  VNC_LISTENING_SCRIPT,
} from "./ingress.ts";
import type { ProjectdConnection } from "./projectd/client.ts";
import { GUEST_BUSYBOX } from "./session-env.ts";

async function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const s = net.createServer().listen(0, "127.0.0.1", () => {
      const port = (s.address() as net.AddressInfo).port;
      s.close(() => resolve(port));
    });
  });
}

/** Connects, writes `send`, half-closes, and collects what comes back until close. */
async function roundTrip(host: string, port: number, send: string): Promise<string> {
  return new Promise((resolve) => {
    const c = net.connect({ host, port, allowHalfOpen: true });
    let got = "";
    c.on("data", (d: Buffer) => (got += d.toString()));
    c.once("connect", () => c.end(send));
    // A cut connection may end in a reset; what arrived before it is the answer.
    c.once("error", () => undefined);
    c.once("close", () => resolve(got));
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

/** An opener whose "guest" upper-cases what it reads and ends when the host half-closes. */
function echoOpener(log: number[]): IngressOpen {
  return async (port) => {
    log.push(port);
    const [host, guest] = duplexPair();
    let buf = "";
    guest.on("data", (d: Buffer) => (buf += d.toString()));
    guest.on("end", () => guest.end(buf.toUpperCase()));
    return host;
  };
}

const until = async (check: () => boolean): Promise<void> => {
  for (let i = 0; i < 500 && !check(); i++) await new Promise((r) => setTimeout(r, 2));
  expect(check()).toBe(true);
};

describe("listenIngress", () => {
  test("binds 127.0.0.1 only (bind address asserted; another loopback address and the wildcard are refused)", async () => {
    const port = await freePort();
    const l = await listenIngress({ hostPort: port, agentPort: 8000, open: echoOpener([]) });
    try {
      expect([l.host, l.port, l.agentPort]).toEqual([INGRESS_BIND_HOST, port, 8000]);
      // On Linux every 127/8 address is local: a wildcard bind would accept here.
      // Where 127.0.0.2 is not local (macOS without an lo0 alias) the bind address above is the proof.
      if (await secondLoopbackIsLocal()) expect(await refused("127.0.0.2", port)).toBe(true);
      expect(await roundTrip("127.0.0.1", port, "hi")).toBe("HI");
    } finally {
      await l.close();
    }
  });

  test("each connection opens one ingress stream to the agent port; bytes and half-close pass both ways", async () => {
    const port = await freePort();
    const opened: number[] = [];
    const l = await listenIngress({ hostPort: port, agentPort: 3000, open: echoOpener(opened) });
    expect(await roundTrip("127.0.0.1", port, "one")).toBe("ONE");
    expect(await roundTrip("127.0.0.1", port, "two")).toBe("TWO");
    expect(opened).toEqual([3000, 3000]);
    await l.close();
  });

  test.each([
    ["host port 0", { hostPort: 0, agentPort: 80 }],
    ["host port 65536", { hostPort: 65536, agentPort: 80 }],
    ["agent port 0", { hostPort: 1, agentPort: 0 }],
    ["agent port 70000", { hostPort: 1, agentPort: 70000 }],
    ["agent port 1.5", { hostPort: 1, agentPort: 1.5 }],
  ])("%s is refused before any bind or open", async (_name, ports) => {
    const opened: number[] = [];
    await expect(listenIngress({ ...ports, open: echoOpener(opened) })).rejects.toThrow(/must be a port number between 1 and 65535/);
    expect(opened).toEqual([]);
  });

  test("a refused host port (another project's host service) is refused before the bind: the port stays free", async () => {
    const port = await freePort();
    const asked: number[] = [];
    await expect(
      listenIngress({ hostPort: port, agentPort: 80, open: echoOpener([]), hostPortRefusal: (p) => {
        asked.push(p);
        return `port ${p} is another project's host service`;
      } }),
    ).rejects.toThrow(/another project's host service/);
    expect(asked).toEqual([port]);
    expect(await refused("127.0.0.1", port)).toBe(true);
  });

  test("a taken host port is IngressPortInUse", async () => {
    const holder = net.createServer().listen(0, "127.0.0.1");
    await new Promise((r) => holder.once("listening", r));
    const port = (holder.address() as net.AddressInfo).port;
    await expect(listenIngress({ hostPort: port, agentPort: 80, open: echoOpener([]) })).rejects.toBeInstanceOf(IngressPortInUse);
    holder.close();
  });

  test("a guest answer that ends while the host client has fallen behind reaches the client whole", async () => {
    const port = await freePort();
    // The host client reads nothing yet, and the listener's socket to it
    // already holds a few unsent bytes, so the guest's answer queues behind them.
    const realCreateServer = net.createServer;
    let filler = 0;
    const spy = vi.spyOn(net, "createServer").mockImplementation(((...args: Parameters<typeof net.createServer>) => {
      const server = realCreateServer(...args);
      server.prependListener("connection", (socket: net.Socket) => {
        const part = Buffer.alloc(1024, 120);
        while (socket.writableLength === 0) {
          socket.write(part);
          filler += part.length;
        }
      });
      return server;
    }) as typeof net.createServer);
    const total = 4096 + 5;
    let guestClosed!: Promise<void>;
    const l = await listenIngress({
      hostPort: port,
      agentPort: 80,
      open: async () => {
        const [host, guest] = duplexPair();
        guestClosed = new Promise((resolve) => host.once("close", () => resolve()));
        guest.resume();
        guest.on("end", () => guest.end(Buffer.alloc(total, 7)));
        return host;
      },
    });
    spy.mockRestore();
    try {
      const c = net.connect({ host: "127.0.0.1", port, allowHalfOpen: true });
      c.on("error", () => undefined);
      c.pause();
      await new Promise((resolve) => c.once("connect", resolve));
      c.end("request");
      await until(() => guestClosed !== undefined);
      await guestClosed;
      let received = 0;
      c.on("data", (d: Buffer) => (received += d.length));
      const closed = new Promise((resolve) => c.once("close", resolve));
      c.resume();
      await closed;
      expect(received - filler, "bytes of the guest's answer that reached the client").toBe(total);
    } finally {
      await l.close();
    }
  });

  test("an open projectd refuses (the session ended) closes that connection; the listener goes on", async () => {
    const port = await freePort();
    let refuse = true;
    const opened: number[] = [];
    const echo = echoOpener(opened);
    const l = await listenIngress({ hostPort: port, agentPort: 80, open: (p) => (refuse ? Promise.reject(new Error("no such live session")) : echo(p)) });
    expect(await roundTrip("127.0.0.1", port, "x")).toBe("");
    refuse = false;
    expect(await roundTrip("127.0.0.1", port, "y")).toBe("Y");
    await l.close();
  });

  test("an open that hangs is cut at the open timeout", async () => {
    const port = await freePort();
    const l = await listenIngress({ hostPort: port, agentPort: 80, open: () => new Promise<Duplex>(() => {}), openTimeoutMs: 50 });
    expect(await roundTrip("127.0.0.1", port, "x")).toBe("");
    await l.close();
  });

  test("reclaim: close cuts open connections and their streams, and frees the port", async () => {
    const port = await freePort();
    const streams: Duplex[] = [];
    const l = await listenIngress({
      hostPort: port,
      agentPort: 80,
      open: async () => {
        const [host] = duplexPair();
        streams.push(host);
        return host;
      },
    });
    const c = net.connect(port, "127.0.0.1");
    c.on("error", () => {});
    const cut = new Promise((r) => c.once("close", r));
    await until(() => streams.length === 1 && l.connections() === 1);
    await l.close();
    await cut;
    // The ingress stream (in production: its projectd connection) is destroyed with it.
    expect(streams[0]?.destroyed).toBe(true);
    expect(l.connections()).toBe(0);
    expect(await refused("127.0.0.1", port)).toBe(true);
    // And the port can be bound again.
    const again = await listenIngress({ hostPort: port, agentPort: 80, open: echoOpener([]) });
    await again.close();
  });
});

// ---------------------------------------------------------------- one live session

const session = (n: number): ProjectdLiveSession => ({ key: n.toString(16).repeat(64).slice(0, 64), sessionId: `rf-20261124-00000${n}`, agent: "claude", name: `s${n}` });

describe("the one-live-session rule (today's resolveAgentExecTarget)", () => {
  test("exactly one live session is the target", () => {
    expect(chooseIngressSession([session(1)])).toEqual(session(1));
  });
  test("none: refused, naming `runfree`", () => {
    expect(() => chooseIngressSession([])).toThrow("no live session for this project - start one with `runfree` first");
  });
  test("a second live session: refused as today, naming every session", () => {
    expect(() => chooseIngressSession([session(1), session(2)])).toThrow(
      "cannot resolve the agent session: 2 sessions are live (rf-20261124-000001, rf-20261124-000002); this operation needs exactly one",
    );
  });

  function fakeConnection(reply: Record<string, unknown>) {
    const requests: Record<string, unknown>[] = [];
    return {
      requests,
      connection: {
        request: async (body: Readonly<Record<string, unknown>>) => {
          requests.push({ ...body });
          return reply as { ok: boolean };
        },
      } as Pick<ProjectdConnection, "request">,
    };
  }

  test("resolveIngressSession: status only, and a refusal for two sessions or a malformed list (no stream opened)", async () => {
    const one = fakeConnection({ ok: true, liveSessions: [session(1)] });
    expect(await resolveIngressSession(one.connection)).toEqual(session(1));
    const two = fakeConnection({ ok: true, liveSessions: [session(1), session(2)] });
    await expect(resolveIngressSession(two.connection)).rejects.toThrow(/2 sessions are live/);
    const bad = fakeConnection({ ok: true, liveSessions: [{ key: "x" }] });
    await expect(resolveIngressSession(bad.connection)).rejects.toThrow(/malformed session list/);
    for (const c of [one, two, bad]) expect(c.requests).toEqual([{ op: "status" }]);
  });

  test("projectdIngressOpener: every connection names the one key it was made with", async () => {
    const opens: Record<string, unknown>[] = [];
    const connect = async () =>
      ({
        openStream: async (body: Record<string, unknown>) => {
          opens.push(body);
          return duplexPair()[0];
        },
      }) as unknown as ProjectdConnection;
    const open = projectdIngressOpener(connect, session(1).key);
    await open(8000);
    await open(9000);
    expect(opens).toEqual([
      { key: session(1).key, service: "ingress", port: 8000 },
      { key: session(1).key, service: "ingress", port: 9000 },
    ]);
    await expect(open(0)).rejects.toThrow(/between 1 and 65535/);
    expect(opens).toHaveLength(2);
  });
});

// ---------------------------------------------------------------- MCP OAuth callback

describe("the session's MCP OAuth callback (MCP-6)", () => {
  test("the port file is today's, written by Runfree's busybox as uid 1000 with the port as argv", () => {
    expect(GUEST_CALLBACK_PORT_FILE).toBe(SESSION_MCP_CALLBACK_PORT_FILE);
    const r = callbackPortFileRequest(47123);
    expect(r).toMatchObject({ uid: 1000, gid: 1000, env: { PATH: "/run/rf" } });
    expect(r.argv[0]).toBe(GUEST_BUSYBOX);
    expect(r.argv.slice(-2)).toEqual(["47123", GUEST_CALLBACK_PORT_FILE]);
    expect(() => callbackPortFileRequest(0)).toThrow();
  });

  test("a callback for session A never reaches session B: each listener opens only its own session's key", async () => {
    const opens: string[] = [];
    const opener = (key: string): IngressOpen => async (port) => {
      opens.push(`${key}:${port}`);
      const [host, guest] = duplexPair();
      guest.on("data", () => undefined);
      guest.on("end", () => guest.end(key));
      return host;
    };
    const [pa, pb] = [await freePort(), await freePort()];
    const a = await startSessionCallback({ open: opener("A"), candidates: [pa], ipv6Free: async () => true, writePortFile: async () => undefined });
    const b = await startSessionCallback({ open: opener("B"), candidates: [pb], ipv6Free: async () => true, writePortFile: async () => undefined });
    expect(await roundTrip("127.0.0.1", a.port, "GET /callback")).toBe("A");
    expect(await roundTrip("127.0.0.1", b.port, "GET /callback")).toBe("B");
    // A ends: its route is gone; the request is refused on the host, never sent to B.
    await a.close();
    expect(await refused("127.0.0.1", pa)).toBe(true);
    expect(opens).toEqual([`A:${pa}`, `B:${pb}`]);
    await b.close();
  });

  test("candidates: a registered host-service port is skipped without a probe; [::1] taken or 127.0.0.1 busy moves on; the port file names the bound port", async () => {
    const busy = net.createServer().listen(0, "127.0.0.1");
    await new Promise((r) => busy.once("listening", r));
    const busyPort = (busy.address() as net.AddressInfo).port;
    const [registered, v6, good] = [await freePort(), await freePort(), await freePort()];
    const probed: number[] = [];
    const written: number[] = [];
    const l = await startSessionCallback({
      open: echoOpener([]),
      candidates: [registered, v6, busyPort, good],
      registeredHostPorts: new Set([registered]),
      ipv6Free: async (p) => {
        probed.push(p);
        return p !== v6;
      },
      writePortFile: async (p) => void written.push(p),
    });
    expect(l.port).toBe(good);
    expect(probed).toEqual([v6, busyPort, good]);
    expect(written).toEqual([good]);
    expect(await refused("127.0.0.1", registered)).toBe(true);
    await l.close();
    busy.close();
  });

  test("the port file write fails: the listener is closed before the refusal (reclaim: its port is free again)", async () => {
    const port = await freePort();
    await expect(
      startSessionCallback({ open: echoOpener([]), candidates: [port], ipv6Free: async () => true, writePortFile: async () => Promise.reject(new Error("exec exited 1")) }),
    ).rejects.toThrow(/could not be set up: exec exited 1\. Nothing was left running/);
    expect(await refused("127.0.0.1", port)).toBe(true);
  });

  test("no candidate left: a retry refusal, nothing bound", async () => {
    const registered = await freePort();
    await expect(
      startSessionCallback({ open: echoOpener([]), candidates: [registered], registeredHostPorts: new Set([registered]), writePortFile: async () => undefined }),
    ).rejects.toThrow(/no free loopback port among 0 candidates/);
  });
});

// ---------------------------------------------------------------- VNC

/** A fake exec: answers by argv; records every request. */
function fakeVncExec(o: { listeningAfter: number; hasX11vnc: boolean; startStatus?: number; stderr?: string }) {
  const requests: ExecRequest[] = [];
  let listenChecks = 0;
  let started = 0;
  return {
    requests,
    started: () => started,
    exec: {
      capture: async (r: ExecRequest): Promise<CapturedExec> => {
        requests.push(r);
        const script = r.argv.join("\n");
        let status = 1;
        if (r.argv.includes(VNC_LISTENING_SCRIPT)) status = listenChecks++ >= o.listeningAfter ? 0 : 1;
        else if (script.includes("command -v x11vnc")) status = o.hasX11vnc ? 0 : 1;
        else if (r.argv.includes(X11VNC_SCRIPT)) {
          started += 1;
          status = o.startStatus ?? 0;
        }
        return { status, stdout: Buffer.alloc(0), stderr: Buffer.from(r.argv.includes(X11VNC_SCRIPT) ? o.stderr ?? "" : "") };
      },
    },
  };
}

const VNC = { agentPort: 5901, display: ":0", password: "pw123456", clipboard: false, env: { PATH: "/usr/bin:/bin", HOME: "/home/agent" } };
const noDelay = async () => undefined;

describe("startVncServer (x11vnc guest-detached through setsid, as uid 1000; D36)", () => {
  test("already listening: kept, no x11vnc started", async () => {
    const f = fakeVncExec({ listeningAfter: 0, hasX11vnc: true });
    expect(await startVncServer(f.exec, VNC, noDelay)).toBe("running");
    expect(f.started()).toBe(0);
  });

  test("no x11vnc in the image: today's refusal, before any start", async () => {
    const f = fakeVncExec({ listeningAfter: 99, hasX11vnc: false });
    await expect(startVncServer(f.exec, VNC, noDelay)).rejects.toThrow("x11vnc not found in the agent image; add x11vnc and an X server (for example xvfb) to .runfree/image/Dockerfile and run `runfree rebuild`");
    expect(f.started()).toBe(0);
  });

  test("a bad display or port is refused before any exec", async () => {
    const f = fakeVncExec({ listeningAfter: 0, hasX11vnc: true });
    await expect(startVncServer(f.exec, { ...VNC, display: ":0; rm -rf /" }, noDelay)).rejects.toThrow(/--display/);
    await expect(startVncServer(f.exec, { ...VNC, agentPort: 0 }, noDelay)).rejects.toThrow(/--agent-port/);
    expect(f.requests).toEqual([]);
  });

  test("started: today's script under busybox setsid, VNC values in the exec env (never argv), as uid 1000; no handle is held", async () => {
    const f = fakeVncExec({ listeningAfter: 2, hasX11vnc: true });
    expect(await startVncServer(f.exec, VNC, noDelay)).toBe("started");
    const start = f.requests.find((r) => r.argv.includes(X11VNC_SCRIPT));
    expect(start).toEqual(detachedX11vncRequest({ ...VNC.env, VNC_PORT: "5901", VNC_PASSWORD: "pw123456", VNC_DISPLAY: ":0", VNC_CLIPBOARD: "0" }));
    expect(start?.argv.slice(0, 3)).toEqual([GUEST_BUSYBOX, "sh", "-c"]);
    expect(start?.argv[3]).toContain(`${GUEST_BUSYBOX} setsid sh -c`);
    expect(start?.argv[3]).toContain("</dev/null >/dev/null 2>&1");
    expect(start?.argv.join(" ")).not.toContain("pw123456");
    expect(f.requests.every((r) => r.uid === 1000 && r.gid === 1000)).toBe(true);
  });

  test("a failed start or no listener in time: a refusal naming its log", async () => {
    const failed = fakeVncExec({ listeningAfter: 99, hasX11vnc: true, startStatus: 127, stderr: "bad\u001b]0;pwned\u0007 x" });
    const error = (await startVncServer(failed.exec, VNC, noDelay).catch((e: unknown) => e)) as Error;
    expect(error.message).toMatch(/x11vnc did not start in the session \(exit 127\)/);
    expect(error.message).not.toContain("\u001b");
    expect(error.message).toContain("bad?]0;pwned? x");
    const slow = fakeVncExec({ listeningAfter: 99, hasX11vnc: true });
    await expect(startVncServer(slow.exec, VNC, noDelay)).rejects.toThrow(/x11vnc did not start on agent port 5901; it logs to \/tmp\/x11vnc-5901\.log/);
  });

  // The script runs in the Linux guest; only a Linux host has the /proc it reads.
  test.skipIf(process.platform !== "linux")("VNC_LISTENING_SCRIPT reads /proc for real: a listener on the port passes, a free port fails", async () => {
    // The guest runs it with Runfree's busybox; here the host's own printf, cat and grep stand in.
    const script = VNC_LISTENING_SCRIPT.replaceAll(`${GUEST_BUSYBOX} `, "");
    const holder = net.createServer().listen(0, "127.0.0.1");
    await new Promise((r) => holder.once("listening", r));
    const port = (holder.address() as net.AddressInfo).port;
    const free = await freePort();
    const run = (p: number) => childProcess.spawnSync("sh", ["-c", script, "listening", String(p)]).status;
    expect(run(port)).toBe(0);
    holder.close();
    expect(run(free)).toBe(1);
  });
});
