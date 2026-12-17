import { describe, expect, test } from "vitest";

import { type ConfineProfile, dialerProfile, type VmFolders } from "./confine.ts";
import { assertSandboxExec, dialerSeatbeltProfile, SANDBOX_EXEC, sbplPath, seatbeltArgv } from "./seatbelt.ts";

const folders: VmFolders = { stateDir: "/Users/u/.local/state/runfree/projects/0123456789ab", vmDir: "/Users/u/.local/state/runfree/projects/0123456789ab/vm", proxyDir: "/Users/u/.local/state/runfree/projects/0123456789ab/vm/proxy" };
const socketDir = `${folders.vmDir}/dialer`;
const socketPath = `${socketDir}/dialer.sock`;
const BIN = "/opt/homebrew/Cellar/runfree/0.9.0/bin/runfree";
const profile = dialerProfile({ folders, socketDir, runtimePaths: [BIN] });
const command = [BIN, "runtime", "dialer", "--socket", socketPath, "--dns-server", "192.0.2.53"];

describe("the dialer's Seatbelt profile (D28 on macOS, D41)", () => {
  test("exact text: deny by default; TCP 443/53 and UDP 53 out; its own socket only; reads of the runtime and the loader only; exec of itself only", () => {
    expect(dialerSeatbeltProfile({ profile, socketPath, command })).toBe(
      [
        "(version 1)",
        "(deny default)",
        `(allow process-exec (literal "${BIN}"))`,
        "(allow process-info* (target self))",
        "(allow signal (target self))",
        "(allow sysctl-read)",
        `(allow file-read* (subpath "/usr/lib") (subpath "/System/Library/dyld") (subpath "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld") (subpath "/System/Cryptexes/OS/System/Library/dyld") (subpath "/usr/share/icu") (subpath "${BIN}"))`,
        `(allow file-read* (literal "/dev/null") (literal "/dev/urandom"))`,
        `(allow file-read-data (literal "/"))`,
        `(allow file-write-data (literal "/dev/null"))`,
        `(allow file-read-metadata ${[
          "/",
          "/System",
          "/System/Cryptexes",
          "/System/Cryptexes/OS",
          "/System/Cryptexes/OS/System",
          "/System/Cryptexes/OS/System/Library",
          "/System/Library",
          "/System/Volumes",
          "/System/Volumes/Preboot",
          "/System/Volumes/Preboot/Cryptexes",
          "/System/Volumes/Preboot/Cryptexes/OS",
          "/System/Volumes/Preboot/Cryptexes/OS/System",
          "/System/Volumes/Preboot/Cryptexes/OS/System/Library",
          "/Users",
          "/Users/u",
          "/Users/u/.local",
          "/Users/u/.local/state",
          "/Users/u/.local/state/runfree",
          "/Users/u/.local/state/runfree/projects",
          folders.stateDir,
          folders.vmDir,
          socketDir,
          "/dev",
          "/opt",
          "/opt/homebrew",
          "/opt/homebrew/Cellar",
          "/opt/homebrew/Cellar/runfree",
          "/opt/homebrew/Cellar/runfree/0.9.0",
          "/opt/homebrew/Cellar/runfree/0.9.0/bin",
          "/usr",
          "/usr/share",
        ]
          .sort()
          .map((p) => `(literal "${p}")`)
          .join(" ")})`,
        `(allow file-read-metadata file-write-create file-write-unlink (literal "${socketPath}"))`,
        "(allow system-socket (socket-domain AF_INET) (socket-domain AF_UNIX))",
        `(allow network-bind network-inbound (local unix-socket (path-literal "${socketPath}")))`,
        `(allow network-outbound (remote tcp4 "*:443") (remote tcp4 "*:53") (remote udp4 "*:53"))`,
        "",
      ].join("\n"),
    );
  });

  test("names no authority socket, no other folder of vm/, no home folder, no mach service, no fork, no TCP listen", () => {
    const text = dialerSeatbeltProfile({ profile, socketPath, command });
    for (const bad of ["projectd.sock", folders.proxyDir, "mach-lookup", "process-fork", "file-write*", "(remote ip", "local tcp", "network*", "(allow default"]) {
      expect(text).not.toContain(bad);
    }
    // Of /usr/share only the ICU data is readable (the Bun binary's JavaScript engine maps it at start); /usr/share itself is a lookup parent.
    expect(text.match(/\(subpath "\/usr\/share[^"]*"\)/g)).toEqual(['(subpath "/usr/share/icu")']);
    expect(text).not.toContain('(subpath "/usr")');
    // The home folder appears only as a parent whose metadata path lookup needs, never as a read.
    expect(text).not.toMatch(/\(subpath "\/Users\/u"\)/);
    expect(text.match(/\(allow network-outbound[^\n]*/)?.[0]).toBe('(allow network-outbound (remote tcp4 "*:443") (remote tcp4 "*:53") (remote udp4 "*:53"))');
  });

  test("argv: sandbox-exec -p PROFILE, then the dialer command unchanged", () => {
    expect(seatbeltArgv({ sandboxExec: SANDBOX_EXEC, profile: "(version 1)", command: ["/x/runfree", "runtime", "dialer"] })).toEqual([SANDBOX_EXEC, "-p", "(version 1)", "/x/runfree", "runtime", "dialer"]);
  });

  test("a dev build: node's folder and the repo as subpaths; exec of node only", () => {
    const dev = dialerProfile({ folders, socketDir, runtimePaths: ["/Users/u/.nvm/versions/node/v24.0.0", "/Users/u/code/runfree"] });
    const text = dialerSeatbeltProfile({ profile: dev, socketPath, command: ["/Users/u/.nvm/versions/node/v24.0.0/bin/node", "/Users/u/code/runfree/src/cli.ts"] });
    expect(text).toContain('(allow process-exec (literal "/Users/u/.nvm/versions/node/v24.0.0/bin/node"))');
    expect(text).toContain('(subpath "/Users/u/.nvm/versions/node/v24.0.0") (subpath "/Users/u/code/runfree"))');
  });
});

describe("what the profile builder refuses (fail closed before any spawn)", () => {
  test("paths SBPL quoting cannot carry: a quote, a backslash, a control character, a relative or unnormalized path", () => {
    for (const bad of ['/a"b', "/a\\b", "/a\nb", "/a\u0000b", "/a\u007fb", "a/b", "/a/../b", "/a/", ""]) {
      expect(() => sbplPath(bad)).toThrow(/refusing to start the dialer/);
    }
    expect(sbplPath("/Users/u/My Project/é")).toBe('"/Users/u/My Project/é"');
    expect(sbplPath("/")).toBe('"/"');
    const quoted = dialerProfile({ folders, socketDir, runtimePaths: ['/opt/run"free'] });
    expect(() => dialerSeatbeltProfile({ profile: quoted, socketPath, command: ['/opt/run"free', "runtime", "dialer"] })).toThrow(/cannot quote/);
  });

  test("any profile but the dialer's, a second socket folder, a writable path, a socket outside its folder, a command outside the runtime", () => {
    const cases: Array<[ConfineProfile, string, readonly string[], RegExp]> = [
      [{ ...profile, net: "none" }, socketPath, command, /only from the dialer profile/],
      [{ ...profile, helper: "qemu" }, socketPath, command, /only from the dialer profile/],
      [{ ...profile, sock: [socketDir, `${folders.vmDir}/other`] }, socketPath, command, /exactly one socket folder/],
      [{ ...profile, rw: ["/tmp"] }, socketPath, command, /nothing writable/],
      [profile, `${folders.vmDir}/projectd.sock`, command, /dialer socket must be/],
      [profile, socketPath, [], /command is empty/],
      [profile, socketPath, ["/bin/sh", "-c", "x"], /not inside its runtime paths/],
      [profile, socketPath, [`${BIN}x`], /not inside its runtime paths/],
    ];
    for (const [p, sock, cmd, message] of cases) expect(() => dialerSeatbeltProfile({ profile: p, socketPath: sock, command: cmd })).toThrow(message);
  });

  test("the authority-socket rule runs first (dialerProfile): a runtime path above the state folder is refused", () => {
    expect(() => dialerProfile({ folders, socketDir, runtimePaths: ["/Users/u"] })).toThrow(/would expose/);
  });
});

describe("sandbox-exec must be the root-owned system binary", () => {
  const file = (uid: number, mode: number, link = false) => () => ({ isFile: () => !link, isSymbolicLink: () => link, uid, mode });
  test("accepted: a root-owned regular file not writable by group or others", () => {
    expect(assertSandboxExec(SANDBOX_EXEC, file(0, 0o100755))).toBe(SANDBOX_EXEC);
  });
  test("refused: missing, a link, not root's, group- or world-writable", () => {
    expect(() => assertSandboxExec(SANDBOX_EXEC, () => undefined)).toThrow(/missing; the dialer runs only under the macOS sandbox/);
    expect(() => assertSandboxExec(SANDBOX_EXEC, file(0, 0o120755, true))).toThrow(/root-owned system binary/);
    expect(() => assertSandboxExec(SANDBOX_EXEC, file(501, 0o100755))).toThrow(/root-owned system binary/);
    expect(() => assertSandboxExec(SANDBOX_EXEC, file(0, 0o100775))).toThrow(/root-owned system binary/);
    expect(() => assertSandboxExec(SANDBOX_EXEC, file(0, 0o100757))).toThrow(/root-owned system binary/);
  });
});
