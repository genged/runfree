// Host services through the proxy VM on macOS, live: host-services.vm.test.ts's
// assertions with the proxy VM through rf-vz (plan phase M, M1;
// MacLiveProject, mac-live-project.ts).
//
//   test "agent" ─ CONNECT <name>.runfree.internal:P ─▶ relay ─▶ shipped proxy
//     ─▶ bridge listener 127.2.0.1:P in the proxy VM ─▶ guest-opened stream 200000+P
//     ─▶ projectd HostServices (approved P only, 64 per port) ─▶ host 127.0.0.1:P
//
// The host listeners are plain echo servers on loopback ports picked at
// start. No internet.


import fs from "node:fs";
import net from "node:net";

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { HOST_SERVICE_MAX_PER_PORT } from "../../../../packages/cli/src/vm/projectd/host-services.ts";
import { publishTestGeneration, type TestPolicy } from "../../../../packages/cli/src/vm/projectd/proxy-authority.test-harness.ts";
import { waitFor } from "../fixture.ts";
import { leftoverMacFixtureState, processesNaming } from "./mac-fixture.ts";
import { addSession, connectThrough, type LiveClient, liveClient, MacLiveProject, LIVE_BUILD } from "./mac-live-project.ts";

/** The proxy's own cap per session (packages/proxy server.ts default): two sessions fill the per-port cap. */
const PROXY_MAX_PER_SESSION = 32;

class EchoServer {
  readonly sockets = new Set<net.Socket>();
  accepted = 0;
  port = 0;
  readonly #server = net.createServer((s) => {
    this.accepted += 1;
    this.sockets.add(s);
    s.on("error", () => {});
    s.once("close", () => this.sockets.delete(s));
    s.pipe(s);
  });

  async start(): Promise<this> {
    await new Promise<void>((resolve) => this.#server.listen(0, "127.0.0.1", resolve));
    this.port = (this.#server.address() as net.AddressInfo).port;
    return this;
  }

  close(): void {
    for (const s of this.sockets) s.destroy();
    this.#server.close();
  }
}

const project = new MacLiveProject();
const approved = new EchoServer();
const unlisted = new EchoServer();
let c: LiveClient;
const slots: number[] = [];
const owners: LiveClient[] = [];

const policy = (withService: boolean): TestPolicy => ({
  hosts: ["api.example.com"],
  ...(withService ? { hostServices: { devdb: { target: "host-loopback" as const, port: approved.port } } } : {}),
});

beforeAll(async () => {
  await approved.start();
  await unlisted.start();
  project.prepare(policy(true));
  await project.start({ policy: policy(true) });
  c = await liveClient(project.paths);
  expect(await c.call("setPolicy", { build: LIVE_BUILD })).toMatchObject({ ok: true });
  for (const n of [1, 2, 3]) {
    const owner = await liveClient(project.paths);
    owners.push(owner);
    slots.push((await addSession(owner, project, n)).slot);
  }
});

afterAll(async () => {
  for (const o of owners) o.close();
  c?.close();
  await project.stop();
  approved.close();
  unlisted.close();
  await waitFor("every helper to be gone", () => processesNaming(project.root).length === 0);
  project.dispose();
  expect(leftoverMacFixtureState()).toEqual([]);
});

type Tunnel = { socket: net.Socket; status?: number; ended: () => boolean };

/** CONNECT to a host service on `slot`'s egress; on 200, one echo round trip proves the host listener. */
async function tunnel(slot: number, authority: string): Promise<Tunnel> {
  const socket = await project.egress(slot);
  let ended = false;
  socket.once("end", () => (ended = true));
  socket.once("close", () => (ended = true));
  const head = await connectThrough(socket, authority);
  socket.resume();
  if (head.status === 200) {
    let echoed = "";
    socket.on("data", (d: Buffer) => (echoed += d.toString()));
    socket.write("ping");
    await waitFor(`the echo through ${authority}`, () => echoed === "ping" || (ended ? "ended" : undefined));
    if (echoed !== "ping") return { socket, ended: () => true };
  }
  return { socket, ...(head.status === undefined ? {} : { status: head.status }), ended: () => ended };
}

const projectdLog = () => fs.readFileSync(project.paths.log, "utf8");

describe("approved and unapproved ports (VM-HS-1, SEC-6)", () => {
  test("an approved port reaches the host listener through the proxy VM; an unapproved port or name is refused and that host port is never dialled", async () => {
    const ok = await tunnel(slots[0] as number, `devdb.runfree.internal:${approved.port}`);
    expect(ok.status).toBe(200);
    expect(ok.ended()).toBe(false);
    expect(approved.accepted).toBe(1);
    ok.socket.destroy();

    for (const authority of [`devdb.runfree.internal:${unlisted.port}`, `other.runfree.internal:${approved.port}`]) {
      const refused = await tunnel(slots[0] as number, authority);
      refused.socket.destroy();
      expect(refused.status, authority).toBe(403);
    }
    expect(unlisted.accepted).toBe(0);
    expect(approved.accepted).toBe(1);
  });
});

describe("limits (VM-HS-1)", () => {
  test(`at most ${HOST_SERVICE_MAX_PER_PORT} connections per port: the next is refused by projectd before any connect; reclaim: one closes, the next works`, async () => {
    await waitFor("earlier host connections to close", () => approved.sockets.size === 0);
    const base = approved.accepted;
    const open: Tunnel[] = [];
    // Two sessions at the proxy's own per-session cap fill projectd's per-port cap.
    for (const slot of [slots[0], slots[1]] as number[]) {
      for (let i = 0; i < PROXY_MAX_PER_SESSION; i += 1) {
        const t = await tunnel(slot, `devdb.runfree.internal:${approved.port}`);
        expect(t.status).toBe(200);
        expect(t.ended()).toBe(false);
        open.push(t);
      }
    }
    expect(approved.sockets.size).toBe(HOST_SERVICE_MAX_PER_PORT);

    const over = await tunnel(slots[2] as number, `devdb.runfree.internal:${approved.port}`);
    await waitFor("the over-cap tunnel to end", () => over.ended());
    over.socket.destroy();
    expect(approved.accepted).toBe(base + HOST_SERVICE_MAX_PER_PORT);
    await waitFor("projectd to log the cap refusal", () => projectdLog().includes(`host-service stream refused: port ${approved.port} port-cap`));

    (open.pop() as Tunnel).socket.destroy();
    await waitFor("a host connection to free", () => approved.sockets.size < HOST_SERVICE_MAX_PER_PORT);
    const next = await tunnel(slots[2] as number, `devdb.runfree.internal:${approved.port}`);
    expect(next.status).toBe(200);
    expect(next.ended()).toBe(false);
    open.push(next);
    for (const t of open) t.socket.destroy();
    await waitFor("every host connection to close", () => approved.sockets.size === 0);
  });
});

describe("removal (VM-HS-2)", () => {
  test("removing the service from the policy closes a live connection and refuses new ones before any host connect; reclaim: approve it again", async () => {
    const live = await tunnel(slots[0] as number, `devdb.runfree.internal:${approved.port}`);
    expect(live.status).toBe(200);
    await waitFor("the host to hold the connection", () => approved.sockets.size === 1);

    publishTestGeneration(project.paths.stateDir, policy(false));
    expect(await c.call("setPolicy", { build: LIVE_BUILD })).toMatchObject({ ok: true });
    await waitFor("the live host-service connection to be cut", () => live.ended());
    await waitFor("the host side to close", () => approved.sockets.size === 0);

    const accepted = approved.accepted;
    const refused = await tunnel(slots[0] as number, `devdb.runfree.internal:${approved.port}`);
    refused.socket.destroy();
    expect(refused.status).toBe(403);
    expect(approved.accepted).toBe(accepted);

    publishTestGeneration(project.paths.stateDir, policy(true));
    expect(await c.call("setPolicy", { build: LIVE_BUILD })).toMatchObject({ ok: true });
    const back = await tunnel(slots[0] as number, `devdb.runfree.internal:${approved.port}`);
    expect(back.status).toBe(200);
    expect(back.ended()).toBe(false);
    back.socket.destroy();
  });
});
