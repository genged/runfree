// Runtime shims for running the proxy on Bun (spec D25). Each one names the
// Bun behaviour it works around and has a canary test
// (`bun-compat.test.ts`) that fails once Bun changes that behaviour, so the
// shim is deleted then instead of lingering.
//
// `ClientHttp2Session.originSet` (Bun 1.4.4, 1.4.5): Bun keeps the default
// port in each origin (`https://h:443`); Node drops it (`https://h`), as the
// WHATWG origin serialization does. http2-wrapper, which mockttp uses for h2
// upstreams, compares origins as exact strings, so on Bun every h2 request to
// a real :443 upstream missed its own session and failed with 502. The shim
// normalizes each entry with `new URL(origin).origin`. A non-default port is
// kept, as on Node.
import http2 from "node:http2";

type Http2ConnectModule = { connect: typeof http2.connect };

const SHIM_INSTALLED = Symbol.for("runfree.bun-compat.origin-set");

/** The WHATWG serialization of each origin: drops a scheme's default port. */
export function normalizeOriginSet(origins: readonly string[] | undefined): string[] | undefined {
  return origins?.map((origin) => new URL(origin).origin);
}

/**
 * Wraps `connect` so every session's `originSet` getter returns normalized
 * origins. Only the getter is replaced; the session itself is untouched.
 * Idempotent. Takes the module so a test can pass a fake.
 */
export function installHttp2OriginSetShim(module: Http2ConnectModule = http2): void {
  const marked = module as Http2ConnectModule & { [SHIM_INSTALLED]?: true };
  if (marked[SHIM_INSTALLED]) return;
  const connect = module.connect;
  module.connect = function connectWithNormalizedOriginSet(this: unknown, ...args: Parameters<typeof http2.connect>) {
    const session = connect.apply(this, args);
    const descriptor = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(session), "originSet");
    const getter = descriptor?.get;
    if (getter !== undefined) {
      Object.defineProperty(session, "originSet", {
        configurable: true,
        get() {
          return normalizeOriginSet(getter.call(session) as string[] | undefined);
        },
      });
    }
    return session;
  } as typeof http2.connect;
  Object.defineProperty(marked, SHIM_INSTALLED, { value: true });
}

/** Installs every shim when the process runs on Bun; a no-op on Node. */
export function installBunCompatShims(): void {
  if (process.versions.bun === undefined) return;
  installHttp2OriginSetShim();
}
