import fs from "node:fs";
import path from "node:path";

import { describe, expect, test } from "vitest";

import { BUILTIN_AGENT_DESCRIPTORS } from "../agents.ts";

import {
  assertAuthoritySocketRule,
  assertPathsOutsideAuthority,
  assertProfileShape,
  assertStateSharesAreRunfreeOwn,
  type ConfineProfile,
  type ConfineShare,
  type ConfineSide,
  confineArgv,
  DIALER_HOST_PATHS,
  dialerProfile,
  QEMU_BINARY,
  QEMU_HOST_PATHS,
  qemuProfile,
  type VmFolders,
  virtiofsdProfile,
} from "./confine.ts";

const STATE = "/home/u/.local/state/runfree/projects/abc";
const FOLDERS: VmFolders = { stateDir: STATE, vmDir: `${STATE}/vm`, proxyDir: `${STATE}/vm/proxy` };
const SESSION = `${STATE}/vm/s-1-0a1b2c`;
const OTHER_SESSION = `${STATE}/vm/s-3-0c0d0e`;
const SESSION_SIDE: ConfineSide = { kind: "session", sessionDir: SESSION };
const PROXY_SIDE: ConfineSide = { kind: "proxy" };
const ASSETS = "/home/u/.cache/runfree/vm-assets/v1/files";

/** Every authority folder and every parent of one, down to `/`. */
function authorityAndParents(): string[] {
  const out = new Set<string>();
  for (const dir of [FOLDERS.stateDir, FOLDERS.vmDir, FOLDERS.proxyDir]) {
    for (let p = dir; p !== "/"; p = path.dirname(p)) out.add(p);
  }
  return [...out];
}

function agentProfiles(): Record<string, ConfineProfile> {
  return {
    "agent QEMU (kvm)": qemuProfile({
      side: SESSION_SIDE,
      folders: FOLDERS,
      accel: "kvm",
      bootFiles: [`${ASSETS}/kernel/vmlinuz`, `${ASSETS}/initramfs/agent.cpio.gz`],
      roDisks: ["/home/u/.cache/runfree/vm-disks/sha256-x.img"],
      socketDirs: [`${SESSION}/fs`, `${SESSION}/transport`],
    }),
    "agent QEMU (tcg)": qemuProfile({
      side: SESSION_SIDE,
      folders: FOLDERS,
      accel: "tcg",
      bootFiles: [`${ASSETS}/kernel/vmlinuz`, `${ASSETS}/initramfs/agent.cpio.gz`],
      socketDirs: [`${SESSION}/fs`],
    }),
    "agent virtiofsd": virtiofsdProfile({
      side: SESSION_SIDE,
      folders: FOLDERS,
      assetDir: `${ASSETS}/virtiofsd`,
      socketDir: `${SESSION}/fs`,
      shares: AGENT_SHARES,
    }),
  };
}

/** A share planner's output for one agent VM (VM-AG-5). */
const AGENT_SHARES: readonly ConfineShare[] = [
  { name: "workspace", hostPath: "/home/u/src/project", readOnly: false },
  { name: "claude", hostPath: `${STATE}/claude`, readOnly: false },
  // VM-AG-5a: a single file through a Runfree-owned folder holding only it.
  { name: "gitconfig", hostPath: `${SESSION}/file-gitconfig`, readOnly: true },
  { name: "inbox", hostPath: `${STATE}/inbox`, readOnly: true },
];

/** virtiofsd with one share at `hostPath`; the rest of the profile is valid. */
function oneShare(hostPath: string, name = "x"): ConfineProfile {
  return virtiofsdProfile({
    side: SESSION_SIDE,
    folders: FOLDERS,
    assetDir: `${ASSETS}/virtiofsd`,
    socketDir: `${SESSION}/fs-x`,
    shares: [{ name, hostPath, readOnly: true }],
  });
}

const listed = (p: ConfineProfile) => [...p.ro, ...p.rw, ...p.dev, ...p.shares.map((x) => x.hostPath)];

describe("authority-socket rule (S1, VM-CF-2)", () => {
  test("no agent-side profile lists the vm/ folder, the proxy folder, the state folder or any parent", () => {
    const forbidden = authorityAndParents();
    for (const [name, profile] of Object.entries(agentProfiles())) {
      for (const p of listed(profile)) {
        expect(forbidden, `${name} lists ${p}`).not.toContain(p);
        expect(p.startsWith(`${FOLDERS.proxyDir}/`) || p === FOLDERS.proxyDir, `${name} lists ${p}`).toBe(false);
        if (p.startsWith(`${FOLDERS.vmDir}/`)) expect(p.startsWith(`${SESSION}/`), `${name} lists ${p}`).toBe(true);
      }
    }
  });

  test.each(authorityAndParents())("a virtiofsd share of %s is refused", (dir) => {
    expect(() => oneShare(dir)).toThrow(/authority sockets/);
  });

  test.each([
    ["the proxy folder", FOLDERS.proxyDir],
    ["inside the proxy folder", `${FOLDERS.proxyDir}/disk`],
    ["another session", OTHER_SESSION],
    ["projectd.sock", `${FOLDERS.vmDir}/projectd.sock`],
  ])("a virtiofsd share of %s is refused", (_label, dir) => {
    expect(() => oneShare(dir)).toThrow(/refusing to start a VM helper/);
  });

  test("one bad share among good ones refuses the whole profile", () => {
    expect(() =>
      virtiofsdProfile({
        side: SESSION_SIDE,
        folders: FOLDERS,
        assetDir: `${ASSETS}/virtiofsd`,
        socketDir: `${SESSION}/fs`,
        shares: [...AGENT_SHARES, { name: "state", hostPath: STATE, readOnly: true }],
      }),
    ).toThrow(/authority sockets/);
  });

  test.each([
    ["the proxy folder's socket", `${FOLDERS.proxyDir}/proxy.vsock`],
    ["another session", `${OTHER_SESSION}/fs-workspace`],
    ["projectd.sock", `${FOLDERS.vmDir}/projectd.sock`],
    ["a vm/ sibling", `${FOLDERS.vmDir}/sessions`],
  ])("an agent profile listing %s is refused", (_label, p) => {
    expect(() => assertAuthoritySocketRule({ ro: [p], rw: [], dev: [], shares: [] }, SESSION_SIDE, FOLDERS)).toThrow(/refusing to start a VM helper/);
  });

  test("a socket folder (review R1) is held to the same rule as every listed path", () => {
    for (const p of [FOLDERS.vmDir, FOLDERS.proxyDir, OTHER_SESSION]) {
      expect(() => assertAuthoritySocketRule({ ro: [], rw: [], sock: [p], dev: [], shares: [] }, SESSION_SIDE, FOLDERS), p).toThrow(/refusing to start a VM helper/);
    }
    expect(() => assertProfileShape({ ro: ["/a"], rw: [], sock: ["/a/b"], dev: [], shares: [] })).toThrow(/overlap/);
  });

  test("a session folder inside the proxy folder or outside vm/ is refused", () => {
    for (const sessionDir of [`${FOLDERS.proxyDir}/s-1`, "/tmp/s-1", FOLDERS.vmDir]) {
      expect(() => assertAuthoritySocketRule({ ro: [], rw: [], dev: [], shares: [] }, { kind: "session", sessionDir }, FOLDERS)).toThrow();
    }
  });

  test("proxy profiles may list the proxy folder and inside it, nothing else under vm/ and no parent", () => {
    const qemu = qemuProfile({ side: PROXY_SIDE, folders: FOLDERS, accel: "kvm", bootFiles: [`${ASSETS}/kernel/vmlinuz`], socketDirs: [FOLDERS.proxyDir] });
    expect(qemu.ro).toContain(FOLDERS.proxyDir);
    for (const p of [SESSION, FOLDERS.vmDir, STATE, `${FOLDERS.vmDir}/projectd.sock`]) {
      expect(() => assertAuthoritySocketRule({ ro: [p], rw: [], dev: [], shares: [] }, PROXY_SIDE, FOLDERS), p).toThrow();
    }
    expect(() => assertAuthoritySocketRule({ ro: [], rw: [`${FOLDERS.proxyDir}/vsock`], dev: [], shares: [] }, PROXY_SIDE, FOLDERS)).not.toThrow();
  });

  test("a share inside the state folder must be one of Runfree's own: proxy-ca/private, control/ and other state files are refused", () => {
    const share = (hostPath: string): ConfineShare => ({ name: "m9", hostPath, readOnly: false });
    const fsProfile = (hostPath: string) => () =>
      virtiofsdProfile({ side: SESSION_SIDE, folders: FOLDERS, assetDir: `${ASSETS}/virtiofsd`, socketDir: `${SESSION}/fs`, shares: [share(hostPath)] });
    for (const p of [`${STATE}/proxy-ca/private`, `${STATE}/proxy-ca`, `${STATE}/control`, `${STATE}/sessions`, `${STATE}/runtime`, `${STATE}/mounts`, `${STATE}/vm-volumes`, `${STATE}/mounts/a/b`, `${STATE}/claude/sub`, `${STATE}/gitconfig`]) {
      expect(fsProfile(p), p).toThrow(/is inside the state folder .* but is not one of Runfree's own shares/);
      expect(() => assertStateSharesAreRunfreeOwn([p], SESSION_SIDE, FOLDERS), p).toThrow(/not one of Runfree's own shares/);
    }
    for (const p of ["claude", "codex", "pi", "claude-json", "antigravity-config", "antigravity-gemini", "inbox", "proxy-ca/public", "mounts/project-codex-mask", "vm-volumes/runfree-0123456789ab_deps"].map((r) => `${STATE}/${r}`)) {
      expect(fsProfile(p), p).not.toThrow();
    }
    // Every built-in agent's state is shareable: a folder mount as itself, a file mount by its folder.
    for (const mount of BUILTIN_AGENT_DESCRIPTORS.flatMap((a) => a.stateMounts)) {
      const p = `${STATE}/${mount.kind === "file" ? path.posix.dirname(mount.hostSubdir) : mount.hostSubdir}`;
      expect(() => assertStateSharesAreRunfreeOwn([p], SESSION_SIDE, FOLDERS), p).not.toThrow();
    }
    // A read-only file's copy in the session's own folder, and anything outside the state folder.
    expect(() => assertStateSharesAreRunfreeOwn([`${SESSION}/file-shares/m1`, "/home/u/work"], SESSION_SIDE, FOLDERS)).not.toThrow();
    // Another session's folder is still refused by the vm/ rule.
    expect(fsProfile(`${OTHER_SESSION}/file-shares/m1`)).toThrow(/outside the helper's own folder/);
  });

  test("the path-list form (macOS rf-vz, no profile) refuses exactly what a profile listing the same paths refuses", () => {
    const candidates = [...authorityAndParents(), `${OTHER_SESSION}/x`, `${FOLDERS.vmDir}/projectd.sock`, `${FOLDERS.proxyDir}/p`, `${SESSION}/scratch/disk-0.img`, `${SESSION}/file-shares/m1`, `${STATE}/vm-volumes/v`, "/home/u/work", "rel/path", "/a/../b"];
    for (const side of [SESSION_SIDE, PROXY_SIDE]) {
      for (const p of candidates) {
        const viaProfile = (() => {
          try {
            assertAuthoritySocketRule({ ro: [p], rw: [], dev: [], shares: [] }, side, FOLDERS);
            return "ok";
          } catch (error) {
            return (error as Error).message;
          }
        })();
        const viaPaths = (() => {
          try {
            assertPathsOutsideAuthority([p], side, FOLDERS);
            return "ok";
          } catch (error) {
            return (error as Error).message;
          }
        })();
        expect(viaPaths, `${side.kind} ${p}`).toBe(viaProfile);
      }
    }
    // The session's own folder and paths outside every authority folder pass.
    expect(() => assertPathsOutsideAuthority([`${SESSION}/scratch/disk-0.img`, "/home/u/work", `${STATE}/vm-volumes/v`], SESSION_SIDE, FOLDERS)).not.toThrow();
    // The folder checks run even with no path.
    expect(() => assertPathsOutsideAuthority([], { kind: "session", sessionDir: OTHER_SESSION.replace("/vm/", "/") }, FOLDERS)).toThrow(/must be inside/);
  });
});

describe("helper profiles", () => {
  test("agent QEMU: host QEMU install, boot files, disks and socket folders read-only; nothing writable; KVM only with kvm", () => {
    const p = agentProfiles()["agent QEMU (kvm)"] as ConfineProfile;
    expect(p).toEqual({
      helper: "qemu",
      ro: [
        ...QEMU_HOST_PATHS,
        `${ASSETS}/kernel/vmlinuz`,
        `${ASSETS}/initramfs/agent.cpio.gz`,
        "/home/u/.cache/runfree/vm-disks/sha256-x.img",
        `${SESSION}/fs`,
        `${SESSION}/transport`,
      ],
      rw: [],
      sock: [],
      dev: ["/dev/kvm", "/dev/null", "/dev/zero", "/dev/urandom"],
      shares: [],
    });
    expect((agentProfiles()["agent QEMU (tcg)"] as ConfineProfile).dev).toEqual(["/dev/null", "/dev/zero", "/dev/urandom"]);
  });

  test("virtiofsd: one per VM with its asset folder, its socket folder and every share; nothing under host /usr or /etc", () => {
    const p = agentProfiles()["agent virtiofsd"] as ConfineProfile;
    // The guest's session user (1000:1000) is the host user inside its namespace, so guest creates work (finding 1).
    expect(p).toEqual({ helper: "virtiofsd", innerId: { uid: 1000, gid: 1000 }, ro: [`${ASSETS}/virtiofsd`], rw: [`${SESSION}/fs`], sock: [], dev: ["/dev/null"], shares: AGENT_SHARES });
    for (const x of listed(p)) expect(x.startsWith("/usr") || x.startsWith("/etc"), x).toBe(false);
  });

  test("every share comes from the planner input: none added, dropped, renamed or widened", () => {
    const planned: ConfineShare[] = [
      { name: "workspace", hostPath: "/home/u/src/p", readOnly: false },
      { name: "git-common", hostPath: "/home/u/src/main/.git", readOnly: false },
      { name: "codex-mask", hostPath: `${SESSION}/codex-mask`, readOnly: true },
    ];
    for (const shares of [[], planned.slice(0, 1), planned]) {
      const profile = virtiofsdProfile({ side: SESSION_SIDE, folders: FOLDERS, assetDir: `${ASSETS}/virtiofsd`, socketDir: `${SESSION}/fs`, shares });
      expect(profile.shares).toEqual(shares);
      // No share host path leaks into the plain lists (that would bind it at its host path).
      for (const s of shares) expect([...profile.ro, ...profile.rw]).not.toContain(s.hostPath);
      const argv = confineArgv({ rfconfine: "/x/rfconfine", parentPid: 9, profile, command: ["/bin/virtiofsd"] });
      const fromArgv: ConfineShare[] = [];
      argv.forEach((a, i) => {
        if (a === "--share-ro" || a === "--share-rw") fromArgv.push({ name: argv[i + 1] as string, hostPath: argv[i + 2] as string, readOnly: a === "--share-ro" });
      });
      expect(fromArgv).toEqual(shares);
    }
  });

  test.each([
    ["relative", "home/u/x"],
    ["dot-dot", "/home/u/../x"],
    ["trailing slash", "/home/u/x/"],
    ["reserved /proc", "/proc/self"],
    ["reserved /scratch", "/scratch/x"],
    ["reserved /share", "/share/x"],
  ])("a %s share path is refused before any spawn", (_label, hostPath) => {
    expect(() => oneShare(hostPath)).toThrow(/refusing to start a VM helper/);
  });

  test.each(["", "..", ".", "a/b", "Work", "a_b", "a".repeat(33)])("share name %j is refused (rfconfine's [a-z0-9-]{1,32})", (name) => {
    expect(() => oneShare("/home/u/src/p", name)).toThrow(/share name must match/);
  });

  test("duplicate share names and overlapping shares are refused (rfconfine refuses them too)", () => {
    const base = { side: SESSION_SIDE, folders: FOLDERS, assetDir: `${ASSETS}/virtiofsd`, socketDir: `${SESSION}/fs` } as const;
    expect(() =>
      virtiofsdProfile({
        ...base,
        shares: [
          { name: "a", hostPath: "/w1", readOnly: true },
          { name: "a", hostPath: "/w2", readOnly: true },
        ],
      }),
    ).toThrow(/duplicate share name/);
    expect(() =>
      virtiofsdProfile({
        ...base,
        shares: [
          { name: "a", hostPath: "/w", readOnly: false },
          { name: "b", hostPath: "/w/sub", readOnly: true },
        ],
      }),
    ).toThrow(/overlap/);
    expect(() => oneShare(ASSETS)).toThrow(/overlap/);
  });
});

describe("confineArgv", () => {
  test("--inner-id: virtiofsd's argv carries 1000:1000 right after the parent pid; QEMU's and the dialer's never do", () => {
    const profiles = agentProfiles();
    const fs = confineArgv({ rfconfine: "/x/rfconfine", parentPid: 9, profile: profiles["agent virtiofsd"] as ConfineProfile, command: ["/bin/virtiofsd"] });
    expect(fs.slice(0, 5)).toEqual(["/x/rfconfine", "run", "9", "--inner-id", "1000:1000"]);
    for (const name of ["agent QEMU (kvm)", "agent QEMU (tcg)"]) {
      expect(confineArgv({ rfconfine: "/x/rfconfine", parentPid: 9, profile: profiles[name] as ConfineProfile, command: ["/bin/q"] })).not.toContain("--inner-id");
    }
    const dialerP = dialerProfile({ folders: FOLDERS, socketDir: `${FOLDERS.vmDir}/dialer`, runtimePaths: ["/home/u/.local/bin/runfree"] });
    expect(confineArgv({ rfconfine: "/x/rfconfine", parentPid: 9, profile: dialerP, command: ["/home/u/.local/bin/runfree", "runtime", "dialer"] })).not.toContain("--inner-id");
  });

  test("--inner-id is refused on any helper but virtiofsd, and for root or a bad id", () => {
    const q = agentProfiles()["agent QEMU (kvm)"] as ConfineProfile;
    expect(() => confineArgv({ rfconfine: "/x/rfconfine", parentPid: 9, profile: { ...q, innerId: { uid: 1000, gid: 1000 } }, command: ["/bin/q"] })).toThrow(/only virtiofsd/);
    const dialerP = dialerProfile({ folders: FOLDERS, socketDir: `${FOLDERS.vmDir}/dialer`, runtimePaths: ["/home/u/.local/bin/runfree"] });
    expect(() => confineArgv({ rfconfine: "/x/rfconfine", parentPid: 9, profile: { ...dialerP, innerId: { uid: 1000, gid: 1000 } }, command: ["/bin/d"] })).toThrow(/only virtiofsd/);
    const v = agentProfiles()["agent virtiofsd"] as ConfineProfile;
    for (const innerId of [{ uid: 0, gid: 1000 }, { uid: 1000, gid: 0 }, { uid: -1, gid: 1 }, { uid: 1.5, gid: 1 }, { uid: 2 ** 32 - 1, gid: 1 }]) {
      expect(() => confineArgv({ rfconfine: "/x/rfconfine", parentPid: 9, profile: { ...v, innerId }, command: ["/bin/v"] })).toThrow(/inner id/);
    }
  });

  const profile: ConfineProfile = { ro: ["/usr", "/a"], rw: ["/b"], sock: ["/k"], dev: ["/dev/null"], shares: [{ name: "ws", hostPath: "/w", readOnly: false }, { name: "in", hostPath: "/i", readOnly: true }] };

  test("is the exact rfconfine run command line", () => {
    expect(confineArgv({ rfconfine: "/x/rfconfine", parentPid: 99, profile, command: [QEMU_BINARY, "-M", "microvm"] })).toEqual([
      "/x/rfconfine",
      "run",
      "99",
      "--ro",
      "/usr",
      "--ro",
      "/a",
      "--rw",
      "/b",
      "--sock",
      "/k",
      "--dev",
      "/dev/null",
      "--share-rw",
      "ws",
      "/w",
      "--share-ro",
      "in",
      "/i",
      "--",
      QEMU_BINARY,
      "-M",
      "microvm",
    ]);
  });

  test.each([
    [{ command: ["qemu-system-x86_64"] }, /absolute path/],
    [{ command: [] }, /absolute path/],
    [{ parentPid: 0 }, /parent pid/],
    [{ rfconfine: "rfconfine" }, /rfconfine path/],
    [{ command: ["/bin/x", "a\0b"] }, /NUL/],
  ] as const)("refuses %j", (override, message) => {
    expect(() => confineArgv({ rfconfine: "/x/rfconfine", parentPid: 99, profile, command: ["/bin/x"], ...override })).toThrow(message);
  });
});

describe("dialer profile (D28): the host network for the dialer only", () => {
  const DIALER_DIR = `${STATE}/vm/dialer`;
  const RUNFREE = "/home/u/.local/bin/runfree";
  const dialer = () => dialerProfile({ folders: FOLDERS, socketDir: DIALER_DIR, runtimePaths: [RUNFREE] });

  test("host C library and the runfree executable read-only, its socket folder a socket folder (review R1), host network with TCP connect to 443 and 53", () => {
    expect(dialer()).toEqual({
      helper: "dialer",
      net: "host",
      ro: [...DIALER_HOST_PATHS, RUNFREE],
      rw: [],
      sock: [DIALER_DIR],
      dev: ["/dev/null", "/dev/urandom"],
      shares: [],
    });
    const argv = confineArgv({ rfconfine: "/x/rfconfine", parentPid: 7, profile: dialer(), command: [RUNFREE, "runtime", "dialer"] });
    expect(argv.slice(0, 9)).toEqual(["/x/rfconfine", "run", "7", "--net", "host", "--connect-tcp", "443", "--connect-tcp", "53"]);
    // An executable already under /usr is not listed twice (rfconfine refuses overlaps).
    expect(dialerProfile({ folders: FOLDERS, socketDir: DIALER_DIR, runtimePaths: ["/usr/local/bin/runfree"] }).ro).toEqual([...DIALER_HOST_PATHS]);
  });

  test.each([
    ["the proxy folder", FOLDERS.proxyDir],
    ["inside the proxy folder", `${FOLDERS.proxyDir}/dialer`],
    ["the vm folder", FOLDERS.vmDir],
    ["outside the vm folder", "/tmp/dialer"],
    ["a session folder", SESSION],
    ["another folder in vm/", `${FOLDERS.vmDir}/dialer2`],
  ])("a socket folder in %s is refused (the proxy VM's serial sockets live there)", (_label, socketDir) => {
    expect(() => dialerProfile({ folders: FOLDERS, socketDir, runtimePaths: [RUNFREE] })).toThrow(/refusing to start a VM helper/);
  });

  test("a runtime path that would expose an authority folder is refused", () => {
    for (const p of [STATE, FOLDERS.vmDir, "/home/u"]) {
      expect(() => dialerProfile({ folders: FOLDERS, socketDir: DIALER_DIR, runtimePaths: [p] }), p).toThrow(/authority sockets/);
    }
  });

  test("no other helper can get the host network, from a builder or a hand-made profile", () => {
    const [qemu, , fsd] = Object.values(agentProfiles()) as ConfineProfile[];
    for (const p of [qemu, fsd] as ConfineProfile[]) {
      expect(() => confineArgv({ rfconfine: "/x/rfconfine", parentPid: 7, profile: { ...p, net: "host" }, command: ["/bin/x"] })).toThrow(/only the dialer may use the host network/);
    }
    expect(() => confineArgv({ rfconfine: "/x/rfconfine", parentPid: 7, profile: { ro: [], rw: [], dev: [], shares: [], net: "host" }, command: ["/bin/x"] })).toThrow(
      /only the dialer/,
    );
    for (const helper of ["qemu", "virtiofsd"] as const) {
      expect(() =>
        confineArgv({ rfconfine: "/x/rfconfine", parentPid: 7, profile: { helper, net: "host", ro: [], rw: [], dev: [], shares: [] }, command: ["/bin/x"] }),
      ).toThrow(/only the dialer/);
    }
    expect(() => confineArgv({ rfconfine: "/x/rfconfine", parentPid: 7, profile: { ...dialer(), net: "bridge" as "host" }, command: ["/bin/x"] })).toThrow(/unknown network mode/);
    // Without `net: "host"` no network flag is emitted.
    for (const p of [qemu, fsd] as ConfineProfile[]) {
      const argv = confineArgv({ rfconfine: "/x/rfconfine", parentPid: 7, profile: p, command: ["/bin/x"] });
      expect(argv).not.toContain("--net");
      expect(argv).not.toContain("--connect-tcp");
    }
  });

  test("the dialer profile takes no shares and no device beyond /dev/null and /dev/urandom", () => {
    const base = dialer();
    expect(() => confineArgv({ rfconfine: "/x/rfconfine", parentPid: 7, profile: { ...base, dev: ["/dev/kvm"] }, command: ["/bin/x"] })).toThrow(/no device/);
    expect(() =>
      confineArgv({ rfconfine: "/x/rfconfine", parentPid: 7, profile: { ...base, shares: [{ name: "w", hostPath: "/w", readOnly: true }] }, command: ["/bin/x"] }),
    ).toThrow(/no shares/);
  });
});

describe("no widening test hooks in production source (S10)", () => {
  test("no VM host module names --test-landlock-only or a widening rftest value", () => {
    const dir = path.dirname(new URL(import.meta.url).pathname);
    for (const name of fs.readdirSync(dir)) {
      if (!name.endsWith(".ts") || name.endsWith(".test.ts")) continue;
      const text = fs.readFileSync(path.join(dir, name), "utf8");
      expect(text, name).not.toContain("--test-landlock-only");
      expect(text, name).not.toContain("testLandlockOnly");
      for (const m of text.matchAll(/rftest=([A-Za-z0-9_-]+)/g)) expect(m[1], `${name}: ${m[0]}`).toMatch(/^breaklock/);
    }
  });
});

describe("scratch folder (VM-AG-1, M1): the agent QEMU's snapshot layer on host disk", () => {
  const SCRATCH = `${SESSION}/scratch`;
  const agentQemu = (scratchDir?: string) =>
    qemuProfile({
      side: SESSION_SIDE,
      folders: FOLDERS,
      accel: "kvm",
      bootFiles: [`${ASSETS}/kernel/vmlinuz`],
      roDisks: ["/home/u/.cache/runfree/vm-disks/sha256-x.img"],
      socketDirs: [],
      serverSocketDir: SESSION,
      ...(scratchDir === undefined ? {} : { scratchDir }),
    });

  test("the agent QEMU takes its session folder's scratch/ under its socket folder; argv carries --scratch once", () => {
    const p = agentQemu(SCRATCH);
    expect(p.scratch).toBe(SCRATCH);
    expect(p.sock).toEqual([SESSION]);
    const argv = confineArgv({ rfconfine: "/x/rfconfine", parentPid: 7, profile: p, command: [QEMU_BINARY] });
    expect(argv.slice(0, 5)).toEqual(["/x/rfconfine", "run", "7", "--scratch", SCRATCH]);
    expect(argv.filter((a) => a === "--scratch")).toHaveLength(1);
  });

  test("without a scratch folder no flag is emitted (virtiofsd, the proxy, the converter and the dialer keep the tmpfs)", () => {
    const profiles = [...Object.values(agentProfiles()), agentQemu()];
    for (const p of profiles) {
      expect(p.scratch).toBeUndefined();
      expect(confineArgv({ rfconfine: "/x/rfconfine", parentPid: 7, profile: p, command: ["/bin/x"] })).not.toContain("--scratch");
    }
  });

  test("only a session's QEMU may take one: refused for virtiofsd, the dialer, an unnamed helper and the proxy side", () => {
    const base = { ro: [], rw: [], dev: [], shares: [], scratch: SCRATCH };
    for (const helper of ["virtiofsd", "dialer", undefined] as const) {
      expect(() => assertProfileShape({ ...base, ...(helper === undefined ? {} : { helper }) })).toThrow(/only the agent QEMU takes a scratch folder/);
    }
    expect(() => assertProfileShape({ ...base, helper: "dialer", net: "host" })).toThrow(/scratch/);
    expect(() => assertAuthoritySocketRule({ ...base, helper: "qemu", scratch: `${FOLDERS.proxyDir}/scratch` }, PROXY_SIDE, FOLDERS)).toThrow(/only a session's QEMU takes a scratch folder/);
  });

  test("it must be inside the session's own folder, and overlaps nothing but a socket folder strictly above it", () => {
    expect(() => agentQemu(`${OTHER_SESSION}/scratch`)).toThrow(/outside the helper's own folder/);
    expect(() => agentQemu(`${FOLDERS.vmDir}/scratch`)).toThrow(/outside the helper's own folder/);
    expect(() => agentQemu(SESSION)).toThrow(/overlap/);
    expect(() => agentQemu("/scratch")).toThrow(/reserved/);
    expect(() => agentQemu("scratch")).toThrow(/absolute and normalized/);
    const q = { helper: "qemu" as const, ro: [], rw: [], dev: [], shares: [], scratch: SCRATCH };
    for (const field of ["ro", "rw", "dev"] as const) {
      expect(() => assertProfileShape({ ...q, [field]: [SESSION] })).toThrow(/overlap/);
      expect(() => assertProfileShape({ ...q, [field]: [`${SCRATCH}/a`] })).toThrow(/overlap/);
    }
    expect(() => assertProfileShape({ ...q, sock: [`${SCRATCH}/a`] })).toThrow(/overlap/);
    expect(() => assertProfileShape({ ...q, shares: [{ name: "w", hostPath: SESSION, readOnly: false }] })).toThrow(/overlap/);
    expect(() => assertProfileShape({ ...q, sock: [SESSION] })).not.toThrow();
  });
});
