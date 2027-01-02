// Sessions in the project daemon (VM runtime spec VM-PD-3, VM-PD-4, VM-PD-4a,
// VM-PD-8, VM-BR-3..5, SEC-16, D4, D30; plan WP2.6; security rule SESS-8).
//
//   addSession (one connection owns it)
//     parse + prove the session file, parse the VM launch spec,
//     same project and admission generation as the live sessions
//                                      ── refusals: nothing allocated, nothing written
//     ─▶ slot (fresh; VM-PD-8 reclaim at zero live sessions)
//     ─▶ put eligibility.json              (widened to this session's agent first, F1)
//     ─▶ put ip-reuse/requests/<ip>.json   (binds the address to this key for the proxy's lifetime)
//     ─▶ put sessions/<key>.json           (real launchMode, lease aliveUntil)
//     ─▶ relay attached to slot            (egress → session stream 100000+slot only)
//     ─▶ launchAgentVm                     (agent-vm.ts; the VM's egress opens go to that relay;
//                                           boot proof and netns proof before it resolves; aborted
//                                           at once when the session ends while it starts)
//     ─▶ live: file renewed every 30 s
//
//   teardown (removeSession, connection closed, VM ended, daemon stop)
//     relay cut ─▶ VM killed ─▶ queued writes drained ─▶ session file deleted ─▶ slot released
//     ─▶ eligibility.json narrowed (deleted with the last session)
//
// Eligibility (decision F1): projectd owns `/run/runfree-sessions/eligibility.json`,
// the list of agent identities the proxy admits. It builds the list from its
// own session table (every session not ending), never from the CLI, and
// pushes it again after every session change and every proxy VM boot
// (`republish`, before any session file). A proxy without the file serves no
// session. The file holds one control-plane digest and epoch, so a session
// whose differ from the live sessions' is refused (`eligibility-conflict`)
// until they end. Pushes run one at a time and each reads the table when it
// runs, so the last push always matches the table.
//
// SESS-8: the relay is cut (and the VM gone) before the file is deleted, so
// no request from this session reaches the proxy after its admission is
// withdrawn. Every proxy write of a session goes through that session's own
// queue, so a renewal in flight can never re-create a deleted file. A
// failed delete leaves a file that expires on its lease (five minutes);
// its address is still never handed out again, since slot indexes start
// over only after a proxy VM restart, which wipes every file (VM-PD-8). So,
// as SESS-8 requires, no address is reused while a file can still admit it.
//
// The ip-reuse request is left in place on teardown: the slot is never
// handed out again in this daemon lifetime (SEC-16), so the binding only
// keeps a late write for the old key from claiming the address, as today's
// fence does. A proxy VM restart clears it with everything else.
//
// The proxy VM side (control writes, its rf.net mux, restart) is the daemon's
// `ProxyVm` (WP2.4) and the agent VM boot is WP3.x; both reach this table
// through `SessionHooks`. A proxy write never waits for a proxy VM boot: it
// fails at once while none serves, and the fresh boot re-pushes every live
// session (`republish`).

import { randomBytes as cryptoRandomBytes } from "node:crypto";
import type { Duplex } from "node:stream";

import {
  type AddSessionReply,
  type ProjectdError,
  projectdError,
  type ProjectdLiveSession,
  type RemoveSessionReply,
} from "@runfree/runtime-contracts/projectd-api";
import {
  mintSessionFileNonce,
  parseSessionFileV1,
  serializeSessionFileV1,
  SESSION_FILE_SCHEMA_VERSION,
  SESSION_IP_REUSE_DIR,
  sessionFilePath,
  type SessionFileV1,
  type SessionIpAssignment,
} from "@runfree/runtime-contracts/session-file";
import {
  SESSION_ADMISSION_LEASE_MAX_DURATION_MS,
  SESSION_KEY_PATTERN,
  SESSION_SAFE_ID_PATTERN,
  type SessionLaunchMode,
} from "@runfree/runtime-contracts/session-registry";
import { MUX_SERVICES } from "@runfree/runtime-contracts/vm-mux-frames";
import { createSessionAdmissionEligibility, serializeSessionAdmissionEligibility } from "@runfree/runtime-contracts/session-admission";
import { SESSION_ELIGIBILITY_PATH } from "@runfree/runtime-contracts/session-file";

import { type AgentVmSpec, parseAgentVmSpec } from "../agent-vm-spec.ts";

import type { MuxStream } from "../mux.ts";
import { EgressRelay, type EgressRelayOptions, type RelaySession } from "./relay.ts";
import { SlotAllocator, slotSourceIp } from "./slots.ts";

/**
 * VM-PD-4: the daemon renews each live session's lease this often. Same
 * value as today's `SESSION_HEARTBEAT_CADENCE_MS`; not imported, so the VM
 * daemon does not load the Docker heartbeat module.
 */
export const SESSION_RENEW_MS = 30_000;
/** The lease each write grants; the proxy drops a session whose daemon stopped renewing within this. */
export const SESSION_LEASE_MS = SESSION_ADMISSION_LEASE_MAX_DURATION_MS;

/** The proxy VM, as the session table uses it (WP2.4 control client, rf.net mux, restart). */
export type SessionProxy = Readonly<{
  /** Control `put`: atomic write of an allowlisted proxy path (VM-PX-5). */
  put(path: string, data: string): Promise<void>;
  /** Control `delete` of an allowlisted proxy path; an absent file is not an error. */
  remove(path: string): Promise<void>;
  /** Opens a host-side session stream on the proxy VM's current rf.net mux; throws when it is not up or refuses. */
  open(service: number): Duplex;
  /** VM-PD-8: a fresh proxy VM boot (every session file and ip-reuse binding gone). Resolves once it serves again. */
  restart(reason: string): Promise<void>;
}>;

export type AgentVmLaunch = Readonly<{
  slot: number;
  key: string;
  agent: string;
  launchMode: SessionLaunchMode;
  /** The CLI's launch spec: image disk and planned shares (parsed before any side effect). */
  vm: AgentVmSpec;
  /** The agent rf.net mux's guest-open handler: the session's relay. */
  onNetOpen(stream: MuxStream): void;
  /**
   * Aborted when the session ends while its VM is still starting (its
   * connection closed, removeSession, daemon stop): the launch kills the VM
   * at once, during the boot and netns proof waits too, instead of after the
   * launch settles (user decision 2026-11-24, plan WP3.3).
   */
  signal: AbortSignal;
}>;

/** One running agent VM (WP3.x). projectd is its helpers' parent (D30). */
export type AgentVmHandle = Readonly<{
  /** Opens a host stream on the agent's rf.ctl (exec 7000, ingress 7001); throws when the mux refuses. */
  openCtl(service: number): Duplex;
  /** Kills the VM's helpers and waits for them. Idempotent. */
  kill(): Promise<void>;
  /** Settles when the VM ended by itself (helper died, VM-MX-2 violation) or was killed; the value says why. */
  readonly exited: Promise<string>;
}>;

export type SessionHooks = Readonly<{
  proxy: SessionProxy;
  /** Boots the agent VM: boot proof and netns proof before it resolves; a failed proof rejects with the VM gone. */
  launchAgentVm(launch: AgentVmLaunch): Promise<AgentVmHandle>;
}>;

export type SessionTableDeps = SessionHooks & Readonly<{
  now(): number;
  randomBytes(size: number): Buffer;
  setInterval(fn: () => void, ms: number): unknown;
  clearInterval(handle: unknown): void;
  log(line: string): void;
  /** This daemon's agent network id: 64 hex, fixed for its lifetime. */
  networkId: string;
  /** This daemon's project (12 hex): every session and the eligibility file name it. */
  projectId: string;
  maxSlots?: number;
  relay?: Pick<EgressRelayOptions, "maxStreams" | "perSessionMax">;
}>;

export function defaultSessionTableDeps(hooks: SessionHooks, log: (line: string) => void, projectId: string): SessionTableDeps {
  return {
    ...hooks,
    projectId,
    now: () => Date.now(),
    randomBytes: (size) => cryptoRandomBytes(size),
    setInterval: (fn, ms) => setInterval(fn, ms),
    clearInterval: (handle) => clearInterval(handle as NodeJS.Timeout),
    log,
    networkId: cryptoRandomBytes(32).toString("hex"),
  };
}

/** The fields the CLI supplies; the daemon adds the runtime identity, the address and the lease. */
const ADD_SESSION_FIELDS = [
  "agent",
  "projectId",
  "sessionId",
  "selectedAgentImageId",
  "sessionAgentGenerationDigest",
  "controlPlaneGenerationDigest",
  "admissionContractEpoch",
  "launchMode",
  "credentials",
  "mcpServers",
  "name",
  "command",
  "agentCommand",
  "hostTty",
  "hostTermProgram",
  "startedAt",
  "vm",
] as const;

type Identity = Omit<SessionFileV1, "nonce" | "inspectedAt" | "aliveUntil">;
type AddSessionInput = Readonly<{ agent: string; vm: AgentVmSpec; fields: Omit<Identity, "sessionKey" | "sessionIncarnation" | "sourceIp" | "containerId" | "networkId" | "v"> }>;

const HEX64 = "0".repeat(64);

/**
 * The addSession body. Every field rule is the session file's own
 * (`parseSessionFileV1`, the proxy's reader): the fields are proved by
 * building a file around stand-in runtime identity, before any slot or write.
 */
export function parseAddSessionBody(body: Readonly<Record<string, unknown>>): AddSessionInput | ProjectdError {
  for (const key of Object.keys(body)) {
    if (!(ADD_SESSION_FIELDS as readonly string[]).includes(key)) return projectdError("bad-request", `addSession has an unknown field ${JSON.stringify(key.slice(0, 64))}`);
  }
  const { agent, vm: vmValue, ...fields } = body;
  if (typeof agent !== "string" || !SESSION_SAFE_ID_PATTERN.test(agent)) return projectdError("bad-request", "addSession needs an agent name");
  const vm = parseAgentVmSpec(vmValue);
  if ("ok" in vm) return vm;
  const at = new Date(0).toISOString();
  const candidate = {
    v: SESSION_FILE_SCHEMA_VERSION,
    ...fields,
    sessionKey: HEX64,
    sessionIncarnation: HEX64,
    sourceIp: slotSourceIp(1),
    containerId: HEX64,
    networkId: HEX64,
    nonce: "0".repeat(32),
    inspectedAt: at,
    aliveUntil: new Date(SESSION_LEASE_MS).toISOString(),
  } as unknown as SessionFileV1;
  if (parseSessionFileV1(serializeSessionFileV1(candidate), HEX64) === undefined) {
    return projectdError("bad-request", "addSession fields do not make a valid session file (project, session id, image and generation digests, epoch, launchMode, credentials, mcpServers, name, command, startedAt)");
  }
  return Object.freeze({ agent, vm, fields: fields as AddSessionInput["fields"] });
}

function sessionKeyOf(body: Readonly<Record<string, unknown>>, op: string): string | ProjectdError {
  const { key } = body;
  if (typeof key !== "string" || !SESSION_KEY_PATTERN.test(key)) return projectdError("bad-request", `${op} needs a session key`);
  return key;
}

export function ipReusePath(ip: string): string {
  return `${SESSION_IP_REUSE_DIR}/requests/${ip}.json`;
}

type Session = {
  readonly key: string;
  readonly slot: number;
  readonly ip: string;
  readonly owner: object;
  readonly agent: string;
  readonly identity: Identity;
  state: "adding" | "live" | "removing";
  relay?: RelaySession;
  launch?: Promise<AgentVmHandle>;
  /** Aborts a launch still in flight when the session ends. */
  readonly abort: AbortController;
  vm?: AgentVmHandle;
  timer?: unknown;
  /** Every proxy write of this session, in order. */
  writes: Promise<void>;
  removal?: Promise<void>;
};

class SessionGone extends Error {
  constructor() {
    super("the session ended while it was starting (its connection closed)");
  }
}

export class SessionTable {
  readonly #d: SessionTableDeps;
  readonly #slots: SlotAllocator;
  readonly #relay: EgressRelay;
  readonly #sessions = new Map<string, Session>();
  /** Every eligibility write, in order (F1). */
  #eligibilityWrites: Promise<void> = Promise.resolve();
  #reclaim: Promise<void> | undefined;
  #stopping = false;
  #onEnd: ((key: string) => Promise<void>) | undefined;

  constructor(deps: SessionTableDeps) {
    if (!/^[0-9a-f]{64}$/.test(deps.networkId)) throw new Error("bad agent network id");
    if (!/^[0-9a-f]{12}$/.test(deps.projectId)) throw new Error("bad project id");
    this.#d = deps;
    this.#slots = new SlotAllocator(deps.maxSlots);
    this.#relay = new EgressRelay({
      proxy: { open: (service) => deps.proxy.open(service) },
      ...deps.relay,
      onRefused: (slot, reason, detail) => deps.log(`relay refused an egress stream of slot ${slot}: ${reason}${detail ? ` (${detail})` : ""}`),
    });
  }

  /**
   * Called first when a session ends, before its relay is cut and its VM
   * killed: the daemon closes the session's host forwards there (D36).
   */
  onSessionEnd(listener: (key: string) => Promise<void>): void {
    this.#onEnd = listener;
  }

  /** The live session with this key (not starting, not ending). */
  liveSession(key: string): Readonly<{ sessionId: string }> | undefined {
    const s = this.#sessions.get(key);
    return s?.state === "live" ? { sessionId: s.identity.sessionId } : undefined;
  }

  /** Sessions in the table, starting and ending ones included. */
  get size(): number {
    return this.#sessions.size;
  }

  /** Relayed egress streams over all sessions. */
  get relayed(): number {
    return this.#relay.live;
  }

  /** Live sessions only (not starting, not ending), for `status` (plan WP5.1 one-live-session rule). */
  live(): readonly ProjectdLiveSession[] {
    const out: ProjectdLiveSession[] = [];
    for (const s of this.#sessions.values()) {
      if (s.state !== "live") continue;
      out.push(Object.freeze({ key: s.key, sessionId: s.identity.sessionId, agent: s.agent, name: s.identity.name }));
    }
    return Object.freeze(out);
  }

  owned(owner: object): number {
    let n = 0;
    for (const s of this.#sessions.values()) if (s.owner === owner) n += 1;
    return n;
  }

  async add(owner: object, body: Readonly<Record<string, unknown>>): Promise<AddSessionReply | ProjectdError> {
    if (this.#stopping) return projectdError("stopping", "the project daemon is stopping");
    const input = parseAddSessionBody(body);
    if ("ok" in input) return input;
    const refused = this.#admissionRefusal(input.fields);
    if (refused !== undefined) return refused;
    const slot = await this.#allocate();
    if (typeof slot !== "number") return slot;
    if (this.#stopping) {
      this.#slots.release(slot);
      return projectdError("stopping", "the project daemon is stopping");
    }
    // Checked again: another add may have taken the table while this one waited for a slot.
    const late = this.#admissionRefusal(input.fields);
    if (late !== undefined) {
      this.#slots.release(slot);
      return late;
    }
    const hex = (n: number) => this.#d.randomBytes(n).toString("hex");
    const key = hex(32);
    const ip = slotSourceIp(slot);
    const identity: Identity = {
      v: SESSION_FILE_SCHEMA_VERSION,
      ...input.fields,
      sessionKey: key,
      sessionIncarnation: hex(32),
      sourceIp: ip,
      // The VM instance stands where today's container id stands.
      containerId: hex(32),
      networkId: this.#d.networkId,
    };
    const session: Session = { key, slot, ip, owner, agent: input.agent, identity, state: "adding", abort: new AbortController(), writes: Promise.resolve() };
    this.#sessions.set(key, session);
    try {
      // F1: widen first, so the proxy admits this agent before its file lands.
      await this.#pushEligibility();
      this.#assertAdding(session);
      await this.#enqueue(session, () => this.#d.proxy.put(ipReusePath(ip), this.#ipReuseBytes(session)));
      this.#assertAdding(session);
      await this.#enqueue(session, () => this.#putFile(session));
      this.#assertAdding(session);
      const relay = this.#relay.attach(slot);
      session.relay = relay;
      session.launch = this.#d.launchAgentVm({
        slot,
        key,
        agent: input.agent,
        launchMode: identity.launchMode,
        vm: input.vm,
        onNetOpen: (s) => relay.onGuestOpen(s),
        signal: session.abort.signal,
      });
      session.vm = await session.launch;
      this.#assertAdding(session);
      session.state = "live";
      session.timer = this.#d.setInterval(() => void this.#renew(session), SESSION_RENEW_MS);
      const vm = session.vm;
      void vm.exited.then(
        (why) => this.#vmEnded(session, why),
        (error: unknown) => this.#vmEnded(session, error instanceof Error ? error.message : String(error)),
      );
      this.#d.log(`session ${key.slice(0, 12)} live: slot ${slot} ip ${ip} agent ${input.agent} ${identity.launchMode}`);
      return Object.freeze({ ok: true, key, slot, ip, networkId: this.#d.networkId });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      await this.#teardown(session, `start failed: ${message}`);
      return projectdError("session-failed", `the session did not start: ${message}`);
    }
  }

  /** removeSession: only the connection that added the session may remove it. */
  async remove(owner: object, body: Readonly<Record<string, unknown>>): Promise<RemoveSessionReply | ProjectdError> {
    const key = sessionKeyOf(body, "removeSession");
    if (typeof key !== "string") return key;
    const session = this.#sessions.get(key);
    if (session === undefined || session.owner !== owner) return projectdError("unknown-session", "no such session on this connection");
    await this.#teardown(session, "removeSession");
    return Object.freeze({ ok: true, removed: true });
  }

  /** VM-PD-4, VM-PD-4a: the connection closed, so its sessions (and their VMs) end. */
  async endOwner(owner: object, why: string): Promise<void> {
    const mine = [...this.#sessions.values()].filter((s) => s.owner === owner);
    await Promise.all(mine.map((s) => this.#teardown(s, why)));
  }

  /**
   * openStream (D29): a host-opened exec or ingress stream on a live
   * session's agent rf.ctl. Ingress writes the port line itself, so the
   * caller's bytes start after it. Every refusal comes before any open.
   */
  openStream(body: Readonly<Record<string, unknown>>): Duplex | ProjectdError {
    for (const field of Object.keys(body)) {
      if (field !== "key" && field !== "service" && field !== "port") return projectdError("bad-request", `openStream has an unknown field ${JSON.stringify(field.slice(0, 64))}`);
    }
    const key = sessionKeyOf(body, "openStream");
    if (typeof key !== "string") return key;
    const { service, port } = body;
    if (service !== "exec" && service !== "ingress") return projectdError("bad-request", "openStream service must be exec or ingress");
    if (service === "exec" && port !== undefined) return projectdError("bad-request", "openStream exec takes no port");
    if (service === "ingress" && (typeof port !== "number" || !Number.isSafeInteger(port) || port < 1 || port > 65535)) {
      return projectdError("bad-request", "openStream ingress needs a port 1-65535");
    }
    const session = this.#sessions.get(key);
    if (session === undefined || session.state !== "live" || session.vm === undefined) return projectdError("unknown-session", "no such live session");
    let stream: Duplex;
    try {
      stream = session.vm.openCtl(service === "exec" ? MUX_SERVICES.exec : MUX_SERVICES.ingress);
    } catch (error) {
      return projectdError("stream-refused", `the agent VM refused the ${service} stream: ${error instanceof Error ? error.message : String(error)}`);
    }
    if (service === "ingress") stream.write(`${port as number}\n`);
    return stream;
  }

  /**
   * After a proxy VM boot with sessions (WP2.4 `restart`): push eligibility,
   * then every live or starting session's binding and file again. Slots are
   * not reset (SEC-16).
   */
  async republish(): Promise<void> {
    // Sessions still being added count too: their earlier writes may have gone to the old proxy VM.
    const admitted = this.#admitted();
    if (admitted.length > 0) {
      // F1: a fresh proxy holds no eligibility; it goes before any session file.
      try {
        await this.#pushEligibility();
      } catch (error) {
        this.#d.log(`republish: eligibility push failed: ${(error as Error).message}`);
      }
    }
    await Promise.all(admitted.map(async (s) => {
      try {
        await this.#enqueue(s, async () => {
          if (s.state === "removing") return;
          await this.#d.proxy.put(ipReusePath(s.ip), this.#ipReuseBytes(s));
          await this.#putFile(s);
        });
      } catch (error) {
        this.#d.log(`session ${s.key.slice(0, 12)}: republish failed: ${(error as Error).message}`);
      }
    }));
  }

  /**
   * The proxy VM stopped by itself (helper died, spec §15): every session
   * ends with `why`; new sessions may start once a fresh proxy VM serves.
   */
  async endAll(why: string): Promise<void> {
    await Promise.all([...this.#sessions.values()].map((s) => this.#teardown(s, why)));
  }

  /** Daemon stop: every session ends; no new one starts. */
  async stopAll(why: string): Promise<void> {
    this.#stopping = true;
    await Promise.all([...this.#sessions.values()].map((s) => this.#teardown(s, why)));
  }

  /** Sessions the eligibility file admits: every one not ending. */
  #admitted(): Session[] {
    return [...this.#sessions.values()].filter((s) => s.state !== "removing");
  }

  /** F1: one project, one control-plane digest and epoch per eligibility file. */
  #admissionRefusal(fields: AddSessionInput["fields"]): ProjectdError | undefined {
    if (fields.projectId !== this.#d.projectId) {
      return projectdError("bad-request", `addSession names project ${fields.projectId}, but this daemon serves project ${this.#d.projectId}`);
    }
    const other = this.#admitted()[0];
    if (other === undefined) return undefined;
    if (other.identity.controlPlaneGenerationDigest !== fields.controlPlaneGenerationDigest || other.identity.admissionContractEpoch !== fields.admissionContractEpoch) {
      return projectdError(
        "eligibility-conflict",
        "the live sessions of this project were admitted under another control-plane generation; end them first (the next session after they end is admitted under the new one)",
      );
    }
    return undefined;
  }

  /** The eligibility file the table needs now, or undefined when no session is admitted. */
  #eligibilityBytes(): string | undefined {
    const admitted = this.#admitted();
    const first = admitted[0];
    if (first === undefined) return undefined;
    const pairs = new Map<string, { sessionAgentGenerationDigest: string; selectedAgentImageId: string }>();
    for (const s of admitted) {
      const { sessionAgentGenerationDigest, selectedAgentImageId } = s.identity;
      pairs.set(`${sessionAgentGenerationDigest}\0${selectedAgentImageId}`, { sessionAgentGenerationDigest, selectedAgentImageId });
    }
    return serializeSessionAdmissionEligibility(createSessionAdmissionEligibility({
      projectId: this.#d.projectId,
      controlPlaneGenerationDigest: first.identity.controlPlaneGenerationDigest,
      admissionContractEpoch: first.identity.admissionContractEpoch,
      agentInternalNetworkId: this.#d.networkId,
      allowedSessionAgents: [...pairs.values()],
    }));
  }

  /** F1: one eligibility write at a time; each reads the table when it runs. */
  #pushEligibility(): Promise<void> {
    const run = this.#eligibilityWrites.then(async () => {
      const bytes = this.#eligibilityBytes();
      if (bytes === undefined) await this.#d.proxy.remove(SESSION_ELIGIBILITY_PATH);
      else await this.#d.proxy.put(SESSION_ELIGIBILITY_PATH, bytes);
    });
    this.#eligibilityWrites = run.catch(() => undefined);
    return run;
  }

  async #allocate(): Promise<number | ProjectdError> {
    for (;;) {
      if (this.#reclaim !== undefined) await this.#reclaim.catch(() => undefined);
      const slot = this.#slots.allocate();
      if (slot !== undefined) return slot;
      if (this.#slots.live > 0) {
        return projectdError(
          "slots-exhausted",
          `every session slot of this project daemon was used and ${this.#slots.live} session(s) are still live; end them first (the daemon starts over once none is live)`,
        );
      }
      if (this.#reclaim !== undefined) continue;
      // VM-PD-8: zero live sessions → fresh proxy VM, then slot 1.
      this.#d.log("session slots exhausted with no live session: restarting the proxy VM (VM-PD-8)");
      const reclaim = this.#d.proxy.restart("session slots exhausted").then(() => this.#slots.reset());
      this.#reclaim = reclaim;
      try {
        await reclaim;
      } catch (error) {
        return projectdError("session-failed", `session slots are exhausted and the proxy VM restart failed: ${(error as Error).message}`);
      } finally {
        if (this.#reclaim === reclaim) this.#reclaim = undefined;
      }
    }
  }

  #assertAdding(session: Session): void {
    if (session.state !== "adding") throw new SessionGone();
  }

  #enqueue(session: Session, step: () => Promise<void>): Promise<void> {
    const run = session.writes.then(step);
    session.writes = run.catch(() => undefined);
    return run;
  }

  #ipReuseBytes(session: Session): string {
    const assignment: SessionIpAssignment = { v: 1, sourceIp: session.ip, sessionKey: session.key, nonce: mintSessionFileNonce(this.#d.randomBytes), state: "ready" };
    return `${JSON.stringify(assignment)}\n`;
  }

  async #putFile(session: Session): Promise<void> {
    const now = this.#d.now();
    const file: SessionFileV1 = {
      ...session.identity,
      nonce: mintSessionFileNonce(this.#d.randomBytes),
      inspectedAt: new Date(now).toISOString(),
      aliveUntil: new Date(now + SESSION_LEASE_MS).toISOString(),
    };
    const bytes = serializeSessionFileV1(file);
    // The proxy's own reader, before the write.
    if (parseSessionFileV1(bytes, session.key) === undefined) throw new Error("refusing to write an invalid session file");
    await this.#d.proxy.put(sessionFilePath(session.key), bytes);
  }

  async #renew(session: Session): Promise<void> {
    try {
      await this.#enqueue(session, async () => {
        if (session.state !== "live") return;
        await this.#putFile(session);
      });
    } catch (error) {
      // The previous lease still runs; the next beat tries again.
      this.#d.log(`session ${session.key.slice(0, 12)}: lease renewal failed: ${(error as Error).message}`);
    }
  }

  #vmEnded(session: Session, why: string): void {
    if (session.state !== "live") return;
    this.#d.log(`session ${session.key.slice(0, 12)}: agent VM ended: ${why}`);
    void this.#teardown(session, `agent VM ended: ${why}`);
  }

  #teardown(session: Session, why: string): Promise<void> {
    if (session.removal !== undefined) return session.removal;
    session.state = "removing";
    session.removal = (async () => {
      if (session.timer !== undefined) this.#d.clearInterval(session.timer);
      // D36: the session's host forwards go before anything else of it.
      try {
        await this.#onEnd?.(session.key);
      } catch (error) {
        this.#d.log(`session ${session.key.slice(0, 12)}: closing its forwards failed: ${(error as Error).message}`);
      }
      // SESS-8: cut the relay first; later egress opens are refused.
      session.relay?.detach();
      // A launch still in flight kills its VM now; it settles once the VM is gone.
      session.abort.abort(new SessionGone());
      const vm = session.vm ?? (await session.launch?.catch(() => undefined));
      if (vm !== undefined) {
        try {
          await vm.kill();
        } catch (error) {
          this.#d.log(`session ${session.key.slice(0, 12)}: agent VM kill failed: ${(error as Error).message}`);
        }
      }
      try {
        await this.#enqueue(session, () => this.#d.proxy.remove(sessionFilePath(session.key)));
      } catch (error) {
        this.#d.log(`session ${session.key.slice(0, 12)}: session file delete failed, it expires on its lease: ${(error as Error).message}`);
      }
      this.#slots.release(session.slot);
      this.#sessions.delete(session.key);
      // F1: narrow once the file is gone; with no session left the file goes too.
      try {
        await this.#pushEligibility();
      } catch (error) {
        this.#d.log(`session ${session.key.slice(0, 12)}: eligibility narrowing failed: ${(error as Error).message}`);
      }
      this.#d.log(`session ${session.key.slice(0, 12)} removed (slot ${session.slot}): ${why}`);
    })();
    return session.removal;
  }
}
