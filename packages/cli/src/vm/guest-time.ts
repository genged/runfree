// The host's clock for a guest (VM runtime, macOS phase M): one stream on the
// mux `time` service of a VM's rf.ctl port.
//
//   host ── OPEN time ── "<Unix milliseconds>\n" ──▶ vsockbridge (root) ── clock_settime
//        ◀── "ok\n", FIN ──
//
// A Linux guest on Virtualization.framework has no clock device its kernel
// reads: it boots at 1970, so the proxy VM mints certificates no client
// accepts and refuses every upstream certificate. A guest paused while the
// Mac sleeps also falls behind. The host sends its time before anything in
// the guest needs it (`sendGuestTime`), and again on a timer and after a jump
// of its own clock (`keepGuestTime`). On Linux the guest already reads QEMU's
// clock device; the same messages keep one path.
//
// The guest never sends a time: the service is host-opened only (muxMayOpen).

import type { Duplex } from "node:stream";

export const GUEST_TIME_REPLY = "ok\n";
export const GUEST_TIME_TIMEOUT_MS = 10_000;

/**
 * Sends `now()` to the guest and resolves once the guest answered `ok` (its
 * clock is set). Rejects on any other answer, a reset, an early end or the
 * timeout; the stream is closed either way.
 */
export function sendGuestTime(open: () => Duplex, o: Readonly<{ now?: () => number; timeoutMs?: number }> = {}): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    let stream: Duplex;
    try {
      stream = open();
    } catch (error) {
      reject(error instanceof Error ? error : new Error(String(error)));
      return;
    }
    let got = "";
    let done = false;
    const finish = (error?: Error): void => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      stream.destroy();
      if (error) reject(error);
      else resolve();
    };
    const timer = setTimeout(() => finish(new Error(`the guest did not set its clock within ${o.timeoutMs ?? GUEST_TIME_TIMEOUT_MS} ms`)), o.timeoutMs ?? GUEST_TIME_TIMEOUT_MS);
    stream.on("data", (chunk: Buffer) => {
      got += chunk.toString("latin1");
      if (got === GUEST_TIME_REPLY) finish();
      else if (!GUEST_TIME_REPLY.startsWith(got)) finish(new Error("the guest answered the time message with something else"));
    });
    stream.once("error", (error: Error) => finish(new Error(`the guest refused the time message: ${error.message}`)));
    stream.once("end", () => finish(new Error("the guest closed the time stream before it answered")));
    stream.once("close", () => finish(new Error("the guest closed the time stream before it answered")));
    stream.write(`${Math.trunc((o.now ?? Date.now)())}\n`);
  });
}

/** How often the keeper looks at the host clock. Short, so a wake is seen soon. */
export const GUEST_TIME_TICK_MS = 5_000;
/** The keeper sends the time at least this often: a running guest drifts slowly. */
export const GUEST_TIME_RESEND_MS = 60_000;
/** A tick this far from its due time means the host clock jumped: the Mac slept, or its clock was set. */
export const GUEST_TIME_JUMP_MS = 2_000;

export type GuestTimeKeeperOptions = Readonly<{
  log: (line: string) => void;
  now?: () => number;
  /** Calls `tick` every `ms` until the returned function is called. The default timer does not keep the process alive. */
  every?: (tick: () => void, ms: number) => () => void;
  timeoutMs?: number;
}>;

const DEFAULT_EVERY = (tick: () => void, ms: number): (() => void) => {
  const timer = setInterval(tick, ms);
  timer.unref();
  return () => clearInterval(timer);
};

/**
 * Keeps a guest's clock on the host's after boot: sends the time again every
 * `GUEST_TIME_RESEND_MS`, and at once when the host clock jumped (a guest
 * paused while the Mac slept wakes with the old time). One message at a time.
 * A failed message is logged once per run of failures and tried again on the
 * next tick: a busy guest is not a reason to stop the VM.
 */
export function keepGuestTime(open: () => Duplex, o: GuestTimeKeeperOptions): Readonly<{ stop(): void }> {
  const now = o.now ?? Date.now;
  let last = now();
  let sent = last;
  let busy = false;
  let failing = false;
  let stopped = false;
  const cancel = (o.every ?? DEFAULT_EVERY)(() => {
    if (stopped) return;
    const at = now();
    const jumped = Math.abs(at - last - GUEST_TIME_TICK_MS) > GUEST_TIME_JUMP_MS;
    last = at;
    // `sent` goes back to zero on a jump, so a message already on its way does not hide it.
    if (jumped) sent = 0;
    if (busy || at - sent < GUEST_TIME_RESEND_MS) return;
    busy = true;
    const before = sent;
    sent = at;
    sendGuestTime(open, { now, ...(o.timeoutMs === undefined ? {} : { timeoutMs: o.timeoutMs }) })
      .then(
        () => {
          failing = false;
        },
        (error: Error) => {
          if (sent === at) sent = before;
          if (!stopped && !failing) o.log(`could not set the guest clock again (will keep trying): ${error.message}`);
          failing = true;
        },
      )
      .finally(() => {
        busy = false;
      });
  }, GUEST_TIME_TICK_MS);
  return Object.freeze({
    stop: () => {
      stopped = true;
      cancel();
    },
  });
}
