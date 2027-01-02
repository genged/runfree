// Credential watch cancellation: a session that ends, a Ctrl-C, a parent that
// vanished, or a signal to the watcher stops the credential work it owns.
// Stopping is never a provider failure. Nothing here classifies a source or
// touches the proxy: callers check `assertActive()` before each effect, and
// a `CredentialCancellationError` unwinds them past every failure, removal and
// keep-last-good path.

import fs from "node:fs";
import net from "node:net";

import { deferSignalExit } from "../signal-exit.ts";

export type CredentialStopCause = "lifetime-closed" | "parent-gone" | "SIGINT" | "SIGTERM" | "SIGHUP";

/** The watch was stopped. Never a `TokenResolutionError`: it carries no source verdict. */
export class CredentialCancellationError extends Error {
  readonly stopCause: CredentialStopCause;

  constructor(stopCause: CredentialStopCause) {
    super(`credential watch stopped (${stopCause})`);
    this.name = "CredentialCancellationError";
    this.stopCause = stopCause;
  }
}

/**
 * A synchronous child (a provider or a Docker client) ended by SIGINT, SIGTERM
 * or SIGHUP. The synchronous code cannot tell a host cancellation from the
 * child's own signal, so it does not classify: the async caller decides after
 * `settleHostSignals()`. A Docker client's outcome stays unknown either way.
 */
export class ChildSignaledError extends Error {
  readonly childKind: "provider" | "proxy-client";
  readonly signal: NodeJS.Signals;
  /** A proxy token write's destination, when the child was its client. */
  readonly tokenName?: string;

  constructor(childKind: "provider" | "proxy-client", signal: NodeJS.Signals, tokenName?: string) {
    super(childKind === "proxy-client"
      ? `a proxy token operation ended by ${signal}; its outcome is unknown`
      : `a credential source ended by ${signal}`);
    this.name = "ChildSignaledError";
    this.childKind = childKind;
    this.signal = signal;
    if (tokenName !== undefined) this.tokenName = tokenName;
  }
}

const HOST_STOP_SIGNALS: ReadonlySet<string> = new Set(["SIGINT", "SIGTERM", "SIGHUP"]);

/** Whether a child that ended by `signal` may have been ended by a host stop. */
export function isHostStopSignal(signal: NodeJS.Signals | null | undefined): signal is NodeJS.Signals {
  return signal !== null && signal !== undefined && HOST_STOP_SIGNALS.has(signal);
}

/**
 * Lets a signal that arrived while a synchronous child blocked the event loop
 * reach its JS handler. Two immediates always span a poll phase, whichever
 * phase the caller continues in; one does not from an I/O callback (pinned by
 * signal-exit.test.ts).
 */
export async function settleHostSignals(): Promise<void> {
  await new Promise<void>((resolve) => setImmediate(resolve));
  await new Promise<void>((resolve) => setImmediate(resolve));
}

export type CredentialLifetime = Readonly<{
  /** Aborted on the first stop cause. */
  signal: AbortSignal;
  /** Re-runs the parent probe; throws `CredentialCancellationError` once stopped. */
  assertActive(): void;
  /** The first stop cause, once stopped. */
  stopCause(): CredentialStopCause | undefined;
  /** Work `close()` must see settled before it resolves. */
  own<T>(work: Promise<T>): Promise<T>;
  /** Stops (if active), joins owned work, and disposes listeners. Never throws. */
  close(): Promise<void>;
  /**
   * Where providers run. `own`: each leads a process group the watch owns and
   * ends as a whole. `terminal`: a watch run by hand at a terminal keeps them
   * in its own group and session, so a provider keeps that terminal (a new
   * session has none) and can prompt there. `1password-app`: a session's
   * watcher keeps only 1Password app reads in the session's terminal, so they
   * use the approval given there; every other provider is `own`, so none can
   * read the terminal an attached agent session owns. A provider that keeps
   * the terminal is ended alone, and a terminal Ctrl-C reaches it directly.
   */
  providerGroup: ProviderGroup;
}>;

export type CredentialLifetimeOptions = Readonly<{
  /**
   * The inherited read end of the session's lifetime pipe; the parent never
   * writes. Its end of file stops the lifetime at the next event-loop turn.
   * It comes only once every copy of the write end is closed, so the parent
   * poll below still covers a parent that exits while another process holds one.
   * It is never read synchronously: under Bun the descriptor stays blocking,
   * and a read would wait for the end of file.
   */
  lifetimeFd?: number;
  /**
   * Whether the parent still lives. The synchronous proof, run by every
   * `assertActive()`: `spawnParentAlive` answers it without an event-loop
   * turn, which a check between `spawnSync` calls needs. Also polled every
   * `PARENT_POLL_MS` while the lifetime is active, so a watch that awaits
   * async work stops soon after its parent exits, even if the pipe stays open.
   */
  parentAlive?: () => boolean;
  /** Process signals that stop the lifetime. */
  signals?: readonly NodeJS.Signals[];
  providerGroup?: ProviderGroup;
}>;

export type ProviderGroup = "own" | "terminal" | "1password-app";

/**
 * Where a watch runs its providers. A watch run by hand at a terminal keeps
 * them able to prompt there. A session's watcher keeps the session's terminal
 * for 1Password app reads only: 1Password ties an app approval to the
 * terminal session, so an `op` in a new session would ask again on every
 * read, while any other provider must not read the terminal the attached
 * agent session owns. Without a terminal there is nothing to keep.
 */
export function watchProviderGroup(input: Readonly<{ hasTerminal: boolean; sessionWatcher: boolean }>): ProviderGroup {
  if (!input.hasTerminal) return "own";
  return input.sessionWatcher ? "1password-app" : "terminal";
}

/** Whether this process has a controlling terminal a provider could prompt on. */
export function hasControllingTerminal(): boolean {
  try {
    fs.closeSync(fs.openSync("/dev/tty", "r"));
    return true;
  } catch {
    return false;
  }
}

const LIFETIME_STOP_SIGNALS: readonly NodeJS.Signals[] = ["SIGINT", "SIGTERM", "SIGHUP"];

const PARENT_POLL_MS = 1_000;

/**
 * Whether the process that spawned this one, whose PID the spawner passed as
 * `value`, is still its parent. When a parent exits, the kernel gives the
 * child a new parent (PID 1 or a subreaper) and never gives it back, so a
 * `getppid` that differs proves the spawner is gone. Unlike `kill(pid, 0)`,
 * a process that later gets the old PID does not fool it. One system call:
 * it never blocks. No value (a watch run by hand) is alive; a malformed one
 * is gone.
 */
export function spawnParentAlive(value: string | undefined): boolean {
  if (value === undefined || value === "") return true;
  if (!/^[1-9][0-9]{0,9}$/.test(value)) return false;
  return process.ppid === Number(value);
}

/**
 * One lifetime per watch process. Transitions `active -> stopping` on the first
 * stop cause and `stopping -> joined` in `close()`. Stop causes: the parent
 * probe failing, seen synchronously by `assertActive()` and by a poll within
 * `PARENT_POLL_MS` while the watch awaits; a stop signal, or
 * lifetime pipe EOF/close/error, seen at the next event-loop turn.
 */
export function createCredentialLifetime(options: CredentialLifetimeOptions = {}): CredentialLifetime {
  const controller = new AbortController();
  let cause: CredentialStopCause | undefined;
  const owned = new Set<Promise<unknown>>();
  let parentPoll: ReturnType<typeof setInterval> | undefined;
  const stopParentPoll = (): void => {
    if (parentPoll !== undefined) clearInterval(parentPoll);
    parentPoll = undefined;
  };
  const stop = (next: CredentialStopCause): void => {
    if (cause !== undefined) return;
    cause = next;
    stopParentPoll();
    controller.abort(new CredentialCancellationError(next));
  };

  // Read through a socket, not a read stream: an fs stream on an inherited
  // pipe keeps `process.exit()` from completing while the parent holds the
  // write end, so a signalled watcher would never exit.
  let socket: net.Socket | undefined;
  if (options.lifetimeFd !== undefined) {
    try {
      socket = new net.Socket({ fd: options.lifetimeFd, readable: true, writable: false });
      const ended = (): void => stop("lifetime-closed");
      socket.on("end", ended);
      socket.on("close", ended);
      socket.on("error", ended);
      // The parent never writes; whatever arrives is discarded.
      socket.resume();
    } catch {
      stop("lifetime-closed");
    }
  }

  const signalRelease = deferSignalExit();
  const onSignal = new Map<NodeJS.Signals, () => void>();
  for (const name of options.signals ?? LIFETIME_STOP_SIGNALS) {
    const listener = (): void => stop(name as CredentialStopCause);
    onSignal.set(name, listener);
    process.on(name, listener);
  }

  // Only a parent exit is seen synchronously. A deliberate stop from a live
  // parent (pipe close + SIGTERM to the watcher alone) is seen at the next
  // event-loop turn; until then a synchronous pass may finish effects whose
  // reads completed. That is safe: the stop signals the watcher alone, never a
  // provider, so no read it interrupted is judged here.
  const probe = (): void => {
    if (cause !== undefined) return;
    if (options.parentAlive && !options.parentAlive()) stop("parent-gone");
  };

  // The wake-up that needs no pipe, for a parent exit while the watch awaits
  // (a provider read, a sleep). Unref'd: it never keeps the process alive.
  if (options.parentAlive && cause === undefined) {
    parentPoll = setInterval(probe, PARENT_POLL_MS);
    parentPoll.unref();
  }

  let closing: Promise<void> | undefined;
  return Object.freeze({
    signal: controller.signal,
    assertActive(): void {
      probe();
      if (cause !== undefined) throw new CredentialCancellationError(cause);
    },
    stopCause: () => cause,
    providerGroup: options.providerGroup ?? "own",
    own<T>(work: Promise<T>): Promise<T> {
      owned.add(work);
      const forget = (): void => {
        owned.delete(work);
      };
      work.then(forget, forget);
      return work;
    },
    close(): Promise<void> {
      closing ??= (async () => {
        // A close without a prior cause is the watch ending on its own; owned
        // work is still told to stop.
        if (cause === undefined) {
          cause = "lifetime-closed";
          controller.abort(new CredentialCancellationError(cause));
        }
        stopParentPoll();
        while (owned.size > 0) await Promise.allSettled([...owned]);
        socket?.destroy();
        for (const [name, listener] of onSignal) process.off(name, listener);
        onSignal.clear();
        signalRelease();
      })();
      return closing;
    },
  });
}
