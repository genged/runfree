// Mac-only diagnosis for the dialer's Seatbelt profile (spec D41): node under
// `sandbox-exec -p <dialerSeatbeltProfile>` aborted inside dyld before main
// (libignition, the OS-cryptex lookup). This runs `node -e 0` under the real
// profile and under a few candidate additions, prints each exit, then prints
// the Sandbox deny lines the kernel logged for those runs.
//
// It starts no VM, opens no network connection, and writes nothing but one
// temporary socket folder under /private/tmp (removed at the end). Each run
// that aborts leaves one crash report in ~/Library/Logs/DiagnosticReports.
//
//   pnpm exec tsx scripts/seatbelt-diag.ts

import childProcess from "node:child_process";
import fs from "node:fs";
import path from "node:path";

import { dialerProfile } from "../packages/cli/src/vm/confine.ts";
import { ensureDialerFolder, ensureVmFolder, projectdPathsForVmDir, projectdVmFolders } from "../packages/cli/src/vm/projectd/state.ts";
import { assertSandboxExec, dialerSeatbeltProfile, SANDBOX_EXEC } from "../packages/cli/src/vm/seatbelt.ts";

if (process.platform !== "darwin") throw new Error("seatbelt-diag is for the Mac");
assertSandboxExec();
const NODE = fs.realpathSync.native(process.execPath);
const NODE_HOME = path.dirname(path.dirname(NODE));
const root = fs.realpathSync.native(fs.mkdtempSync("/private/tmp/rfsb-"));
const startedAt = new Date();
try {
  const paths = projectdPathsForVmDir(path.join(root, "state"), path.join(root, "state", "vm"));
  ensureVmFolder(paths);
  ensureDialerFolder(paths);
  const command = [NODE, "-e", "process.stdout.write('started')"];
  const base = dialerSeatbeltProfile({
    profile: dialerProfile({ folders: projectdVmFolders(paths), socketDir: paths.dialerDir, runtimePaths: [NODE_HOME] }),
    socketPath: paths.dialerSocket,
    command,
  });
  // Bisection by operation class. The first run's denials were not logged, so
  // this asks two questions per class: does node start under (allow default)
  // with only this class denied (needed), and under the dialer's profile with
  // only this class added (enough)?
  const CLASSES = [
    "file-read*",
    "file-read-metadata",
    "file-test-existence",
    "file-map-executable",
    "file-ioctl",
    "file-issue-extension",
    "system-fsctl",
    "system-info",
    "sysctl-read",
    "mach-lookup",
    "iokit-open",
    "process-info*",
    "ipc-posix-shm*",
    "user-preference-read",
    "process-codesigning*",
    "system-mac-syscall",
  ];
  const variants: [string, string][] = [
    ["A0 (allow default)", "(version 1)\n(allow default)\n"],
    ["B0 dialer profile", base],
    ...CLASSES.map((c): [string, string] => [`A deny ${c}`, `(version 1)\n(allow default)\n(deny ${c})\n`]),
    ...CLASSES.map((c): [string, string] => [`B + ${c}`, `${base}(allow ${c})\n`]),
    ["B + file-read* of /", `${base}(allow file-read* (subpath "/"))\n`],
  ];
  // A class name this macOS's SBPL does not know fails the parse (no signal, an error on stderr); "every class" leaves those out.
  const known = new Set<string>();
  console.log(`node ${NODE} (${process.version}); macOS ${childProcess.execFileSync("/usr/bin/sw_vers", ["-productVersion"], { encoding: "utf8" }).trim()}`);
  for (const [name, sbpl] of variants) {
    const r = childProcess.spawnSync(SANDBOX_EXEC, ["-p", sbpl, ...command], { encoding: "utf8", env: {}, timeout: 30_000 });
    const started = r.status === 0 && r.stdout === "started";
    console.log(`${started ? "STARTS " : "ABORTS "} ${name}: status=${r.status} signal=${r.signal} stderr=${JSON.stringify(r.stderr.slice(0, 200))}`);
    if (name.startsWith("B + ") && (started || r.signal !== null)) known.add(name.slice(4));
  }
  const every = `${base}${CLASSES.filter((c) => known.has(c)).map((c) => `(allow ${c})`).join("\n")}\n`;
  const r = childProcess.spawnSync(SANDBOX_EXEC, ["-p", every, ...command], { encoding: "utf8", env: {}, timeout: 30_000 });
  console.log(`${r.status === 0 && r.stdout === "started" ? "STARTS " : "ABORTS "} B + every known class (${[...known].join(" ")}): status=${r.status} signal=${r.signal} stderr=${JSON.stringify(r.stderr.slice(0, 200))}`);
  console.log("---- B0 dialer profile ----");
  console.log(base);
  // The kernel logs each denial ("Sandbox: node(PID) deny(1) OPERATION PATH"). A relative window: --start reads local time.
  const seconds = Math.ceil((Date.now() - startedAt.getTime()) / 1000) + 10;
  const log = childProcess.spawnSync("/usr/bin/log", ["show", "--style", "compact", "--last", `${seconds}s`, "--predicate", 'eventMessage CONTAINS "Sandbox: " AND (eventMessage CONTAINS "node(" OR eventMessage CONTAINS "sandbox-exec(")'], {
    encoding: "utf8",
    timeout: 120_000,
    maxBuffer: 64 * 1024 * 1024,
  });
  const lines = (r: string) => [...new Set(r.split("\n").filter((l) => l.includes("Sandbox: ")).map((l) => l.replace(/^\S+ \S+\s+\S+\s+/, "").replace(/\(\d+\)/, "(PID)")))];
  console.log(`---- Sandbox lines from node or sandbox-exec, last ${seconds}s (log status ${log.status}) ----`);
  for (const l of lines(log.stdout).slice(0, 200)) console.log(l);
} finally {
  fs.rmSync(root, { recursive: true, force: true });
}
