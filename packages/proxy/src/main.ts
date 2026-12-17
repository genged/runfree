// The one proxy binary (spec D25, VM-PX-3): `bun build --compile` turns this
// file into `runfree-proxy`, and the first argument picks the role.
//
//   runfree-proxy [entrypoint]   root side in the proxy container: firewall,
//                                state dirs, then re-execs itself as
//                                `setpriv … <this binary> server` (the image CMD)
//   runfree-proxy server         the request proxy, run only as uid 1001
//   runfree-proxy vm-entry       proxy VM root entry (the VM's init after the
//                                kernel lock): control receiver, then the same
//                                `setpriv … server` re-exec (vm-entry.ts)
//   runfree-proxy privilege-probe NAME
//                                one must-fail action of the proxy VM's
//                                privilege proof, run by vm-entry under the
//                                server's setpriv drop (VM-PX-4)
//
// Anything else prints the usage and exits 2 before any module with side
// effects loads. Each role is imported lazily, so `server` never evaluates
// the root entrypoint's module and the reverse.
import { installBunCompatShims } from "./bun-compat.js";

export const PROXY_USAGE = "usage: runfree-proxy [entrypoint | server | vm-entry | privilege-probe NAME]";
export const PROXY_USAGE_EXIT_CODE = 2;

export type ProxyRoles = Readonly<{
  entrypoint: () => Promise<number>;
  // Resolves once the server module has started listening; the process then
  // stays alive on the server's own handles.
  server: () => Promise<void>;
  // Resolves once the control receiver and the guest bridge run.
  vmEntry: () => Promise<void>;
  // Resolves to the probe's exit code, or undefined for an unknown name.
  privilegeProbe: (name: string) => Promise<number | undefined>;
}>;

export type ProxyMainIo = Readonly<{
  stderr: (line: string) => void;
}>;

const defaultRoles: ProxyRoles = {
  entrypoint: async () => (await import("./entrypoint.js")).main(),
  server: async () => {
    await import("./server.js");
  },
  vmEntry: async () => (await import("./vm-entry.js")).runVmEntry(),
  privilegeProbe: async (name) => {
    const { isPrivilegeProbeName, runPrivilegeProbe } = await import("./vm-entry.js");
    return isPrivilegeProbeName(name) ? await runPrivilegeProbe(name) : undefined;
  },
};

const defaultIo: ProxyMainIo = {
  stderr: (line) => process.stderr.write(`${line}\n`),
};

/**
 * Runs the role named by `args` (argv without the runtime and script).
 * Resolves to the exit code to set, or `undefined` when the role keeps the
 * process alive (the server).
 */
export async function runProxyMain(
  args: readonly string[],
  roles: ProxyRoles = defaultRoles,
  io: ProxyMainIo = defaultIo,
): Promise<number | undefined> {
  const role = args[0] ?? "entrypoint";
  if (role === "privilege-probe" && args.length === 2) {
    const code = await roles.privilegeProbe(args[1] ?? "");
    if (code !== undefined) return code;
    io.stderr(PROXY_USAGE);
    return PROXY_USAGE_EXIT_CODE;
  }
  if (args.length > 1) {
    io.stderr(PROXY_USAGE);
    return PROXY_USAGE_EXIT_CODE;
  }
  switch (role) {
    case "entrypoint":
      installBunCompatShims();
      return roles.entrypoint();
    case "server":
      installBunCompatShims();
      await roles.server();
      return undefined;
    case "vm-entry":
      await roles.vmEntry();
      return undefined;
    default:
      io.stderr(PROXY_USAGE);
      return PROXY_USAGE_EXIT_CODE;
  }
}

/** The process-level wrapper: sets the exit code, reports a startup crash. */
export function startProxyMain(args: readonly string[] = process.argv.slice(2)): void {
  runProxyMain(args).then((code) => {
    if (code !== undefined) process.exitCode = code;
  }).catch((error: unknown) => {
    // The entrypoint keeps the prefix that host-side diagnostics match.
    const prefix = (args[0] ?? "entrypoint") === "entrypoint" ? "proxy-firewall" : "runfree-proxy";
    console.error(`${prefix}: startup failed: ${error instanceof Error ? error.stack ?? error.message : String(error)}`);
    process.exitCode = 1;
  });
}

// `import.meta.main`, not an `import.meta.url` comparison: in the compiled
// binary every bundled module shares the URL `file:///$bunfs/root/<name>`,
// so a URL check would fire in each of them.
if (import.meta.main) startProxyMain();
