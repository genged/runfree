import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";

import { afterEach, beforeEach, describe, expect, test } from "vitest";

import { ensureInbox } from "../inbox.ts";
import type { VmFolders } from "./confine.ts";
import type { ConverterVmStart, ExtractResult } from "./converter-vm.ts";
import {
  CONVERT_FREE_HEADROOM_BYTES,
  type ConverterContainer,
  type ConverterDocker,
  ConverterTimeLimitError,
  convertImage,
  type ImageConvertDeps,
  imagesDir,
  outputDiskBytes,
  parseImageId,
  reclaimConverterContainers,
  reclaimStaleConversions,
  requiredFreeBytes,
} from "./image-convert.ts";

const HEX = "c".repeat(64);
const IMAGE_ID = `sha256:${HEX}`;
const SIZE = 10 * 1024 * 1024;
const MY_START = "4242";
const IMAGE_CONFIG = { Env: ["PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8"], User: "agent", WorkingDir: "/workspace", Cmd: ["zsh"] };
const PARSED_CONFIG = {
  version: 1,
  imageId: `sha256:${"c".repeat(64)}`,
  env: { LANG: "C.UTF-8", PATH: "/usr/local/bin:/usr/bin:/bin" },
  user: "agent",
  workingDir: "/workspace",
};

let root: string;
let folders: VmFolders;
let calls: string[];

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), "rf-convert-"));
  const stateDir = path.join(root, "state");
  const vmDir = path.join(stateDir, "vm");
  fs.mkdirSync(vmDir, { recursive: true, mode: 0o700 });
  folders = { stateDir, vmDir, proxyDir: path.join(vmDir, "proxy") };
  calls = [];
  owners = [];
});
afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

test("the converted-disk cache is not the legacy image inbox: a later inbox setup neither moves it nor warns", () => {
  // The project inbox is <state>/inbox, and inbox.ts moves a legacy
  // <state>/images folder into it. The cache must not sit at that name, or
  // the first session after a conversion (a rebuild runs one before any
  // session) would share the converted disks into the agent at /runfree/inbox.
  const cache = imagesDir(folders.stateDir);
  fs.mkdirSync(cache, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(cache, `${HEX}.ext4`), "disk");
  const inbox = path.join(folders.stateDir, "inbox");
  const warnings: string[] = [];

  ensureInbox(inbox, (line) => warnings.push(line));

  expect(fs.readFileSync(path.join(cache, `${HEX}.ext4`), "utf8")).toBe("disk");
  expect(fs.readdirSync(inbox)).toEqual([]);
  expect(warnings).toEqual([]);
});

type Fakes = {
  extract?: (o: ConverterVmStart) => Promise<ExtractResult>;
  free?: number;
  inspectId?: string;
  containerImage?: string;
  finish?: () => Promise<void>;
  boot?: (o: ConverterVmStart) => Promise<void>;
  exportDone?: Promise<void>;
  containers?: ConverterContainer[];
  rmFails?: boolean;
  config?: unknown;
};

let owners: string[];

function deps(f: Fakes = {}): ImageConvertDeps {
  const docker: ConverterDocker = {
    inspectImage: (id) => {
      calls.push(`inspect ${id}`);
      return { id: f.inspectId ?? id, size: SIZE, config: "config" in f ? f.config : IMAGE_CONFIG };
    },
    createContainer: (id, owner) => {
      calls.push(`create ${id}`);
      owners.push(owner);
      return "ctr";
    },
    containerImage: () => f.containerImage ?? IMAGE_ID,
    exportContainer: () => {
      calls.push("export");
      return { stream: Readable.from([Buffer.from("tar")]), done: f.exportDone ?? Promise.resolve() };
    },
    removeContainer: (id) => {
      calls.push(`rm ${id}`);
      if (f.rmFails) throw new Error("docker container rm failed");
    },
    listConverterContainers: () => {
      calls.push("ps");
      return f.containers ?? [];
    },
  };
  return {
    docker,
    // The Linux flow (host mkfs) on any test host; the macOS tests set "darwin".
    platform: "linux",
    freeBytes: () => {
      calls.push("statfs");
      return f.free ?? Number.MAX_SAFE_INTEGER;
    },
    mkfs: (file) => {
      calls.push("mkfs");
      expect(fs.statSync(file).size).toBe(outputDiskBytes(SIZE));
    },
    bootConverter: async (o) => {
      calls.push("boot");
      await f.boot?.(o);
      return {
        extract: async () => {
          calls.push("extract");
          return f.extract ? f.extract(o) : { status: 0, stderr: "" };
        },
        finish: async () => {
          calls.push("finish");
          await f.finish?.();
        },
        stop: async () => {
          calls.push("stop");
        },
      };
    },
    randomId: () => "abc123",
    pid: 777,
    procStartTime: (pid) => (pid === 777 ? MY_START : undefined),
  };
}

const opts = (over: Partial<{ imageId: string; timeLimitMs: number }> = {}) => ({
  imageId: IMAGE_ID,
  folders,
  parts: { dir: "/nonexistent", prefix: "/nonexistent", manifest: { version: "0.0.0", target: "linux-x64" as const, parts: {} } },
  accel: "kvm" as const,
  ...over,
});

const imagesEntries = () => (fs.existsSync(imagesDir(folders.stateDir)) ? fs.readdirSync(imagesDir(folders.stateDir)).sort() : []);

describe("image ID (S14)", () => {
  test.each(["busybox", "busybox:1.37.0", `busybox@sha256:${HEX}`, HEX, `sha256:${HEX.slice(1)}`, `sha256:${HEX.toUpperCase()}`, `sha256:${HEX}\n`])(
    "%j is refused before any Docker call or file",
    async (imageId) => {
      expect(() => parseImageId(imageId)).toThrow(/not a full image ID/);
      await expect(convertImage(opts({ imageId }), deps())).rejects.toThrow(/refusing to convert the project image: .* not a full image ID/);
      expect(calls).toEqual([]);
      expect(imagesEntries()).toEqual([]);
    },
  );

  test("Docker answering for another image is refused before any file", async () => {
    await expect(convertImage(opts(), deps({ inspectId: `sha256:${"d".repeat(64)}` }))).rejects.toThrow(/Docker reports image/);
    expect(calls).toEqual(["ps", `inspect ${IMAGE_ID}`]);
    expect(fs.existsSync(imagesDir(folders.stateDir))).toBe(false);
  });

  test("a container from another image is refused before the VM; temp files and the container are removed", async () => {
    await expect(convertImage(opts(), deps({ containerImage: `sha256:${"e".repeat(64)}` }))).rejects.toThrow(/export container was created from/);
    expect(calls).not.toContain("boot");
    expect(calls).toContain("rm ctr");
    expect(imagesEntries()).toEqual([]);
  });
});

describe("image config (VM-EX-5)", () => {
  test.each([
    ["Env not a list", { Env: "A=1" }],
    ["an Env entry without =", { Env: ["NOEQUALS"] }],
    ["an Env name Docker sessions refuse", { Env: ["BAD-NAME=1"] }],
    ["a control character in an Env value", { Env: ["A=1\u001b[2J"] }],
    ["a duplicate Env name", { Env: ["A=1", "A=2"] }],
    ["a User with a space", { User: "agent root" }],
    ["a relative WorkingDir", { WorkingDir: "workspace" }],
    ["an unnormalized WorkingDir", { WorkingDir: "/workspace/../etc" }],
    ["a config that is not an object", ["Env"]],
  ])("%s is refused after inspect, before any file, container or VM", async (_what, config) => {
    await expect(convertImage(opts(), deps({ config }))).rejects.toThrow(/refusing to use the project image sha256:c+: .*Rebuild the image/);
    expect(calls).toEqual(["ps", `inspect ${IMAGE_ID}`]);
    expect(fs.existsSync(imagesDir(folders.stateDir))).toBe(false);
  });

  test("an image with no config converts with an empty env", async () => {
    const r = await convertImage(opts(), deps({ config: null }));
    expect(r.config).toEqual({ version: 1, imageId: IMAGE_ID, env: {}, user: "", workingDir: "" });
  });
});

describe("macOS (plan phase M, M1): the converter guest formats its disk", () => {
  test("no host mkfs: the sparse file of the Linux size goes to the converter with formatInGuest and no accelerator", async () => {
    const seen: ConverterVmStart[] = [];
    let asked = 0;
    const accel = (): "kvm" => {
      asked += 1;
      return "kvm";
    };
    const { accel: _dropped, ...noAccel } = opts();
    const darwin = { ...deps({ boot: async (o) => void seen.push(o) }), platform: "darwin" as const };
    const r = await convertImage(noAccel, darwin);
    expect(r.converted).toBe(true);
    expect(calls).not.toContain("mkfs");
    expect(calls.slice(0, 8)).toEqual(["ps", `inspect ${IMAGE_ID}`, "statfs", `create ${IMAGE_ID}`, "boot", "export", "extract", "finish"]);
    expect(seen).toHaveLength(1);
    expect(seen[0]?.formatInGuest).toBe(true);
    expect(seen[0]).not.toHaveProperty("accel");
    // The same disk size rule as Linux; the guest formats it.
    expect(fs.statSync(r.disk).size).toBe(outputDiskBytes(SIZE));
    // A lazy accelerator passed anyway is asked once at boot and handed on (Linux semantics).
    seen.length = 0;
    fs.rmSync(r.disk);
    await convertImage({ ...opts(), accel }, darwin);
    expect(asked).toBe(1);
  });

  test("Linux keeps the host mkfs and never asks the guest to format", async () => {
    const seen: ConverterVmStart[] = [];
    await convertImage(opts(), deps({ boot: async (o) => void seen.push(o) }));
    expect(calls).toContain("mkfs");
    expect(seen[0]).not.toHaveProperty("formatInGuest");
  });

  test("a cached disk is still used on macOS, and a lazy accelerator is never asked", async () => {
    await convertImage(opts(), deps());
    calls = [];
    let asked = 0;
    const accel = (): "kvm" => {
      asked += 1;
      return "kvm";
    };
    const r = await convertImage({ ...opts(), accel }, { ...deps(), platform: "darwin" });
    expect(r.converted).toBe(false);
    expect(calls).toEqual([]);
    expect(asked).toBe(0);
  });

  test("on Linux a lazy accelerator is asked only when the converter boots", async () => {
    let asked = 0;
    const seen: (string | undefined)[] = [];
    const accel = (): "kvm" => {
      asked += 1;
      return "kvm";
    };
    await convertImage({ ...opts(), accel }, deps({ boot: async (o) => void seen.push(o.accel) }));
    expect(asked).toBe(1);
    expect(seen).toEqual(["kvm"]);
  });
});

describe("free disk (VM-IC-4)", () => {
  test("required = size × 2 + 1 GiB", () => {
    expect(requiredFreeBytes(SIZE)).toBe(SIZE * 2 + CONVERT_FREE_HEADROOM_BYTES);
  });

  test("one byte short: refused before any VM or file; the message names the reclaim", async () => {
    await expect(convertImage(opts(), deps({ free: requiredFreeBytes(SIZE) - 1 }))).rejects.toThrow(/needs 1\.0 GiB \(image size × 2 \+ 1 GiB\)\. Free disk space, or run `runfree destroy`/);
    expect(calls).toEqual(["ps", `inspect ${IMAGE_ID}`, "statfs"]);
    expect(fs.existsSync(imagesDir(folders.stateDir))).toBe(false);
    expect(fs.readdirSync(folders.vmDir)).toEqual([]);
  });

  test("exactly enough: converts; reclaim after a refusal is simply more free disk", async () => {
    const r = await convertImage(opts(), deps({ free: requiredFreeBytes(SIZE) }));
    expect(r).toEqual({ disk: path.join(imagesDir(folders.stateDir), `${HEX}.ext4`), converted: true, config: PARSED_CONFIG });
  });
});

describe("temp name, rename on success only (VM-IC-3)", () => {
  test("success: the disk is renamed into the cache; owner record, console and container are gone", async () => {
    const r = await convertImage(opts(), deps());
    expect(r.converted).toBe(true);
    expect(imagesEntries()).toEqual([`${HEX}.config.json`, `${HEX}.ext4`]);
    expect(JSON.parse(fs.readFileSync(path.join(imagesDir(folders.stateDir), `${HEX}.config.json`), "utf8"))).toEqual(PARSED_CONFIG);
    expect(fs.statSync(path.join(imagesDir(folders.stateDir))).mode & 0o777).toBe(0o700);
    expect(owners).toEqual([`777:${MY_START}`]);
    expect(calls).toEqual(["ps", `inspect ${IMAGE_ID}`, "statfs", "mkfs", `create ${IMAGE_ID}`, "boot", "export", "extract", "finish", "stop", "stop", "stop", `rm ctr`]);
  });

  test("the boot sees the temp disk, its console and id, never the cache name", async () => {
    let seen: ConverterVmStart | undefined;
    await convertImage(opts(), deps({
        boot: async (o) => {
          seen = o;
        },
      }));
    expect(seen?.disk).toBe(path.join(imagesDir(folders.stateDir), ".convert-abc123.ext4"));
    expect(seen?.consolePath).toBe(path.join(imagesDir(folders.stateDir), ".convert-abc123.console"));
    expect(seen?.id).toBe("abc123");
  });

  test("a cached disk is reused with no Docker call", async () => {
    await convertImage(opts(), deps());
    calls = [];
    expect(await convertImage(opts(), deps())).toEqual({ disk: path.join(imagesDir(folders.stateDir), `${HEX}.ext4`), converted: false, config: PARSED_CONFIG });
    expect(calls).toEqual([]);
  });

  test.each([
    ["missing", (file: string) => fs.rmSync(file)],
    ["malformed", (file: string) => fs.writeFileSync(file, "{")],
    ["for another image", (file: string) => fs.writeFileSync(file, JSON.stringify({ ...PARSED_CONFIG, imageId: `sha256:${"d".repeat(64)}` }))],
    ["a link", (file: string) => {
      fs.rmSync(file);
      fs.symlinkSync("/etc/passwd", file);
    }],
  ])("a cached disk whose config is %s is converted again, which rewrites the config (reclaim)", async (_what, damage) => {
    await convertImage(opts(), deps());
    const configFile = path.join(imagesDir(folders.stateDir), `${HEX}.config.json`);
    damage(configFile);
    calls = [];
    const r = await convertImage(opts(), deps());
    expect(r.converted).toBe(true);
    expect(calls).toContain("boot");
    expect(fs.lstatSync(configFile).isFile()).toBe(true);
    expect(JSON.parse(fs.readFileSync(configFile, "utf8"))).toEqual(PARSED_CONFIG);
    expect(imagesEntries()).toEqual([`${HEX}.config.json`, `${HEX}.ext4`]);
  });

  test("a link in the cache's place is refused, never followed", async () => {
    fs.mkdirSync(imagesDir(folders.stateDir), { mode: 0o700 });
    fs.symlinkSync("/etc/passwd", path.join(imagesDir(folders.stateDir), `${HEX}.ext4`));
    await expect(convertImage(opts(), deps())).rejects.toThrow(/is not a regular file/);
    expect(calls).toEqual([]);
  });

  test("a tar failure leaves no cached disk and no temp file", async () => {
    await expect(convertImage(opts(), deps({ extract: async () => ({ status: 1, stderr: "tar: bad" }) }))).rejects.toThrow(/could not unpack the image \(tar exit 1\): tar: bad/);
    expect(imagesEntries()).toEqual([]);
    expect(calls).toContain("rm ctr");
  });

  test("a failed docker export after tar exited 0 (a cut-off tar) leaves no cached disk", async () => {
    const exportDone = Promise.reject(new Error("docker export exited 1: disk error"));
    exportDone.catch(() => undefined);
    await expect(convertImage(opts(), deps({ exportDone }))).rejects.toThrow(/docker export exited 1/);
    expect(calls).not.toContain("finish");
    expect(imagesEntries()).toEqual([]);
  });

  test("a failed sync or unmount leaves no cached disk", async () => {
    await expect(
      convertImage(
        opts(),
        deps({
          finish: async () => {
            throw new Error("umount failed");
          },
        }),
      ),
    ).rejects.toThrow(/umount failed/);
    expect(imagesEntries()).toEqual([]);
  });
});

describe("time limit (VM-IC-5)", () => {
  test("at the limit: VM stopped, temp disk deleted, no cache entry, even if the work finishes later", async () => {
    let release: () => void = () => {};
    const extract = () =>
      new Promise<ExtractResult>((resolve) => {
        release = () => resolve({ status: 0, stderr: "" });
      });
    const d = deps({ extract });
    const stop = d.bootConverter;
    const pending = convertImage(opts({ timeLimitMs: 50 }), {
      ...d,
      bootConverter: async (o) => {
        const vm = await stop(o);
        return {
          ...vm,
          stop: async () => {
            await vm.stop();
            release();
          },
        };
      },
    });
    await expect(pending).rejects.toBeInstanceOf(ConverterTimeLimitError);
    await expect(pending).rejects.toThrow(/took longer than 0 s|took longer than/);
    expect(imagesEntries()).toEqual([]);
    expect(calls).toContain("stop");
    expect(calls).not.toContain("finish");
  });

  test("a limit above 10 minutes is refused", async () => {
    await expect(convertImage(opts({ timeLimitMs: 10 * 60_000 + 1 }), deps())).rejects.toThrow(RangeError);
    expect(calls).toEqual([]);
  });
});

describe("reclaim after a crash", () => {
  const seed = (id: string, owner: string | undefined) => {
    const dir = imagesDir(folders.stateDir);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (owner !== undefined) fs.writeFileSync(path.join(dir, `.convert-${id}.pid`), owner);
    fs.writeFileSync(path.join(dir, `.convert-${id}.ext4`), "partial");
    fs.writeFileSync(path.join(dir, `.convert-${id}.config`), "partial");
    fs.mkdirSync(path.join(folders.vmDir, `c-${id}`), { mode: 0o700 });
  };

  test("a dead owner's or an ownerless run's files go; a live run's stay; other files are untouched", () => {
    seed("aaaaaa", "999 1\n");
    seed("bbbbbb", undefined);
    seed("cccccc", `777 ${MY_START}\n`);
    seed("dddddd", "777 1\n");
    fs.writeFileSync(path.join(imagesDir(folders.stateDir), `${HEX}.ext4`), "cached");
    fs.mkdirSync(path.join(folders.vmDir, "s-1-abcdef"), { mode: 0o700 });
    reclaimStaleConversions(folders, deps());
    expect(imagesEntries()).toEqual([".convert-cccccc.config", ".convert-cccccc.ext4", ".convert-cccccc.pid", `${HEX}.ext4`]);
    expect(fs.readdirSync(folders.vmDir).sort()).toEqual(["c-cccccc", "s-1-abcdef"]);
  });

  test("a crash mid-way leaves no cache entry; the next run reclaims and converts", async () => {
    seed("aaaaaa", "999 1\n");
    const r = await convertImage(opts(), deps());
    expect(r.converted).toBe(true);
    expect(imagesEntries()).toEqual([`${HEX}.config.json`, `${HEX}.ext4`]);
    expect(fs.readdirSync(folders.vmDir)).toEqual([]);
  });
});

describe("leftover converter containers", () => {
  const ID = (c: string) => c.repeat(64);

  test("a dead owner's, an old run's and an unlabelled container go before the next conversion; a live run's stays", async () => {
    const containers: ConverterContainer[] = [
      { id: ID("1"), owner: "999:1" },
      { id: ID("2"), owner: "" },
      { id: ID("3"), owner: `777:${MY_START}` },
      { id: ID("4"), owner: "777:1" },
      { id: ID("5"), owner: "-1:x" },
    ];
    const r = await convertImage(opts(), deps({ containers }));
    expect(r.converted).toBe(true);
    const firstInspect = calls.indexOf(`inspect ${IMAGE_ID}`);
    expect(calls.slice(0, firstInspect)).toEqual(["ps", `rm ${ID("1")}`, `rm ${ID("2")}`, `rm ${ID("4")}`, `rm ${ID("5")}`]);
    expect(calls).not.toContain(`rm ${ID("3")}`);
  });

  test("a cache hit touches no container", async () => {
    const dir = imagesDir(folders.stateDir);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(dir, `${HEX}.ext4`), "cached");
    fs.writeFileSync(path.join(dir, `${HEX}.config.json`), JSON.stringify(PARSED_CONFIG));
    await convertImage(opts(), deps({ containers: [{ id: ID("1"), owner: "" }] }));
    expect(calls).toEqual([]);
  });

  test("a removal that fails does not block the conversion; the next run tries again", async () => {
    const d = deps({ containers: [{ id: ID("1"), owner: "999:1" }], rmFails: true });
    expect(reclaimConverterContainers(d)).toEqual([]);
    expect(calls).toEqual(["ps", `rm ${ID("1")}`]);
    calls = [];
    const again = deps({ containers: [{ id: ID("1"), owner: "999:1" }] });
    expect(reclaimConverterContainers(again)).toEqual([ID("1")]);
  });

  test("a Docker that cannot list containers refuses before any file or VM", async () => {
    const d = deps();
    const failing = { ...d, docker: { ...d.docker, listConverterContainers: () => {
      throw new Error("docker ps failed (exit 1): Cannot connect to the Docker daemon");
    } } };
    await expect(convertImage(opts(), failing)).rejects.toThrow(/Cannot connect to the Docker daemon/);
    expect(imagesEntries()).toEqual([]);
    expect(calls).not.toContain("boot");
  });
});

describe("asset gc (WP4.1)", () => {
  const OLD = "e".repeat(64);
  const seedOld = () => {
    const dir = imagesDir(folders.stateDir);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(dir, `${OLD}.ext4`), "old build");
    fs.writeFileSync(path.join(dir, `${OLD}.config.json`), "{}");
  };

  test("a new build converts to a new entry; the old build's entry is removed", async () => {
    seedOld();
    const r = await convertImage(opts(), deps());
    expect(r.converted).toBe(true);
    expect(imagesEntries()).toEqual([`${HEX}.config.json`, `${HEX}.ext4`]);
  });

  test("a cache hit runs no gc", async () => {
    await convertImage(opts(), deps());
    seedOld();
    let gcs = 0;
    expect((await convertImage(opts(), { ...deps(), gc: () => {
      gcs += 1;
    } })).converted).toBe(false);
    expect(gcs).toBe(0);
    expect(imagesEntries()).toEqual([`${HEX}.config.json`, `${HEX}.ext4`, `${OLD}.config.json`, `${OLD}.ext4`]);
  });

  test("a failed conversion removes nothing: the old entry stays", async () => {
    seedOld();
    await expect(convertImage(opts(), deps({ extract: async () => ({ status: 1, stderr: "tar: bad" }) }))).rejects.toThrow(/could not unpack/);
    expect(imagesEntries()).toEqual([`${OLD}.config.json`, `${OLD}.ext4`]);
  });

  test("a failed gc does not fail the conversion; reclaim: the next conversion removes the old entry", async () => {
    seedOld();
    const r = await convertImage(opts(), { ...deps(), gc: () => {
      throw new Error("EACCES");
    } });
    expect(r.converted).toBe(true);
    expect(imagesEntries()).toEqual([`${HEX}.config.json`, `${HEX}.ext4`, `${OLD}.config.json`, `${OLD}.ext4`]);
    const next = `sha256:${"f".repeat(64)}`;
    await convertImage(opts({ imageId: next }), deps({ containerImage: next }));
    expect(imagesEntries()).toEqual([`${"f".repeat(64)}.config.json`, `${"f".repeat(64)}.ext4`]);
  });
});
