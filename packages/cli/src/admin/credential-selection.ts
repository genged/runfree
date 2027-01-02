// The credentials one headless run may use. `runfree run` holds its
// `--credential` selection for its whole life, and so does the run's
// credential watcher (`credential sync --watch --only-credentials`). While it
// is held, credential preparation, sync, and the never-ask check act only on
// the selected names. An unselected credential is left exactly as it is: its
// source is not read, and a value the proxy holds for another session of the
// project is neither removed nor reported. The proxy enforces the same
// selection per session, from the session file.
//
// Pure apart from the module-level hold; it imports nothing from admin-core.

import { SESSION_CREDENTIALS_MAX } from "@runfree/runtime-contracts/session-registry";
import { isTokenName } from "@runfree/runtime-contracts/network-policy";

let held: readonly string[] | undefined;
let heldNamed: readonly string[] = [];

/**
 * Parses `--credential` values, each one name or a comma-separated list, into
 * unique names in ascending order. Throws on an empty or invalid name.
 */
export function parseCredentialSelection(values: readonly string[]): readonly string[] {
  const names = new Set<string>();
  for (const value of values) {
    for (const part of value.split(",")) {
      const name = part.trim();
      if (name === "") throw new Error("--credential needs a credential name, or names separated by commas");
      if (!isTokenName(name)) throw new Error(`--credential: ${JSON.stringify(name)} is not a credential name`);
      names.add(name);
    }
  }
  if (names.size > SESSION_CREDENTIALS_MAX) throw new Error(`--credential accepts at most ${SESSION_CREDENTIALS_MAX} credentials`);
  return Object.freeze([...names].sort());
}

/**
 * Holds the selection until the returned release runs (idempotent). One holder
 * per process. `named` are the names a person gave; the others were derived
 * (the tokens of a selected MCP server) and need not exist in the policy.
 */
export function holdCredentialSelection(names: readonly string[], named: readonly string[] = names): () => void {
  if (held !== undefined) throw new Error("internal error: a credential selection is already held");
  const mine = Object.freeze([...names]);
  held = mine;
  heldNamed = Object.freeze([...named]);
  return () => {
    if (held === mine) held = undefined;
  };
}

/** The held selection, or undefined when every credential is in use. */
export function heldCredentialSelection(): readonly string[] | undefined {
  return held;
}

/** The names a person gave in the held selection; empty when none is held. */
export function heldNamedCredentials(): readonly string[] {
  return held === undefined ? [] : heldNamed;
}

export function credentialSelected(name: string): boolean {
  return held === undefined || held.includes(name);
}

/** The entries of a policy's `tokens` that the held selection covers. */
export function selectedTokens<T>(tokens: Readonly<Record<string, T>>): Record<string, T> {
  return Object.fromEntries(Object.entries(tokens).filter(([name]) => credentialSelected(name)));
}
