// Session slots (VM runtime spec VM-BR-5, VM-PD-8, SEC-16, D4; plan WP2.6).
//
//   slot i ∈ 1..4096 ─▶ proxy VM session stream 100000+i ─▶ proxy sees source 127.1.(i>>8).(i&255)
//
// The proxy admits a request by its source address (D4), so a slot is a
// session's identity at the proxy. A slot index is handed out once per daemon
// lifetime and never again, across proxy VM restarts too, since `restart` is
// allowed with live sessions (SEC-16). When the indexes run out:
//
//   live sessions > 0  ─▶ `slots-exhausted`; sessions must end first
//   live sessions = 0  ─▶ the daemon restarts the proxy VM (every session file
//                         and ip-reuse binding gone), then `reset()` → slot 1
//
// A slot stays live from `allocate()` until `release()`, which the session
// table calls only after the session's relay is cut, its VM killed and its
// file deleted (SESS-8). A released slot is still never handed out again.

import { MUX_SESSION_SLOT_MAX, MUX_SESSION_SLOT_MIN } from "@runfree/runtime-contracts/vm-mux-frames";

/** The loopback source the proxy VM's bridge binds for this slot's session stream (spec §7 `sessions`). */
export function slotSourceIp(slot: number): string {
  if (!Number.isSafeInteger(slot) || slot < MUX_SESSION_SLOT_MIN || slot > MUX_SESSION_SLOT_MAX) throw new Error(`bad session slot ${slot}`);
  return `127.1.${slot >> 8}.${slot & 255}`;
}

export class SlotAllocator {
  readonly #max: number;
  readonly #live = new Set<number>();
  #next = MUX_SESSION_SLOT_MIN;

  constructor(max = MUX_SESSION_SLOT_MAX) {
    if (!Number.isSafeInteger(max) || max < MUX_SESSION_SLOT_MIN || max > MUX_SESSION_SLOT_MAX) throw new Error(`bad slot count ${max}`);
    this.#max = max;
  }

  /** Slots allocated and not yet released. */
  get live(): number {
    return this.#live.size;
  }

  /** The next fresh slot, or undefined when every index of this lifetime was used. */
  allocate(): number | undefined {
    if (this.#next > this.#max) return undefined;
    const slot = this.#next;
    this.#next += 1;
    this.#live.add(slot);
    return slot;
  }

  /** The session holding `slot` is fully gone. The index is not handed out again. */
  release(slot: number): void {
    this.#live.delete(slot);
  }

  /**
   * VM-PD-8: start again at slot 1. Only with no live slot, and only after
   * the proxy VM restarted, so no proxy-side state names an old slot.
   */
  reset(): void {
    if (this.#live.size > 0) throw new Error(`refusing to reuse session slots: ${this.#live.size} still live`);
    this.#next = MUX_SESSION_SLOT_MIN;
  }
}
