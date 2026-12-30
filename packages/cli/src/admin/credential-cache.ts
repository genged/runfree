// How long a value read from 1Password is used before 1Password is read again.
// Pure rules only: no file access, no provider, no import of admin-core.ts.
// Nothing here stores a secret; the proxy holds the value and the host receipt
// holds the time it was read.

import { isRecord } from "../strict-primitives.ts";

export const CACHE_FOR_DEFAULT_SECONDS = 24 * 60 * 60;
export const CACHE_FOR_MAX_SECONDS = 30 * 24 * 60 * 60;
export const CACHE_FOR_RANGE = `a whole number of seconds from 0 to ${CACHE_FOR_MAX_SECONDS} (30 days)`;

export type CacheTime = Readonly<{
  seconds: number;
  origin: "credential" | "host default" | "built-in default";
}>;

export function isCacheForSeconds(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= CACHE_FOR_MAX_SECONDS;
}

/**
 * The host-wide default from the parsed defaults file. An existing file must
 * hold a valid `cacheForSeconds`: a missing or misspelled key is refused too,
 * never read as the built-in 24 h.
 */
export function parseCredentialDefaults(raw: unknown): number {
  if (!isRecord(raw)) throw new Error("must be a JSON object");
  if (!isCacheForSeconds(raw.cacheForSeconds)) throw new Error(`cacheForSeconds must be ${CACHE_FOR_RANGE}`);
  return raw.cacheForSeconds;
}

/** The credential's own cache time, else the host default, else 24 h. */
export function effectiveCacheTime(own: number | undefined, hostDefault: number | undefined): CacheTime {
  if (own !== undefined) return { seconds: own, origin: "credential" };
  if (hostDefault !== undefined) return { seconds: hostDefault, origin: "host default" };
  return { seconds: CACHE_FOR_DEFAULT_SECONDS, origin: "built-in default" };
}

/** Fails closed: a negative (clock set back), NaN or missing age or limit is not within it. */
export function isWithinAge(ageMs: number, limitMs: number | undefined): boolean {
  return limitMs !== undefined && ageMs >= 0 && ageMs < limitMs;
}
