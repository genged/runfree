// The one proxy seam between the backends (VM runtime spec D2, VM-PX-2, D25
// fix 6). In the proxy VM there is no network card: every upstream
// connection of the request proxy goes as an HTTP CONNECT to the bridge's
// dialer listener, and the host dialer re-checks it (VM-DL-1). In the Docker
// runtime there is no upstream proxy, and nothing changes.
//
// Who can set it: only `vm-entry`, which builds the server's whole
// environment itself. The Docker entrypoint refuses to start when the
// variable is present (`assertNoProxyUpstreamInDocker`), and the compose file
// the CLI renders never names it. No policy or project file reaches it. The
// value is read once, when the server starts.
//
// Turning it on cannot widen egress: the request policy, the CONNECT guard
// and upstream TLS verification all run before and after it unchanged, and
// the value can only name a loopback port.

export const PROXY_UPSTREAM_ENV = "RUNFREE_PROXY_UPSTREAM";

export type ProxyUpstream = Readonly<{ proxyUrl: string }>;

const LOOPBACK_HTTP = /^http:\/\/127\.0\.0\.1:([1-9][0-9]{0,4})$/;

/**
 * The upstream proxy from the environment: undefined when the variable is
 * absent (the Docker runtime), the parsed value when it is exactly
 * `http://127.0.0.1:<port>`. Any other value refuses the start, so a typo
 * never silently falls back to direct connections.
 */
export function proxyUpstreamFromEnv(env: NodeJS.ProcessEnv = process.env): ProxyUpstream | undefined {
  const value = env[PROXY_UPSTREAM_ENV];
  if (value === undefined) return undefined;
  const port = LOOPBACK_HTTP.exec(value)?.[1];
  if (port === undefined || Number(port) > 65_535) {
    throw new Error(`refusing to start: ${PROXY_UPSTREAM_ENV} must be http://127.0.0.1:<port>, got ${JSON.stringify(value.slice(0, 64))}`);
  }
  return Object.freeze({ proxyUrl: value });
}
