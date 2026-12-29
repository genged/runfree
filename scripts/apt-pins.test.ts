import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";
import { describe, expect, test } from "vitest";

import { aptSnapshotId, type LockWithApt, refreshAptPins } from "./apt-pins.ts";
import type { Fetch, InReleaseVerifier } from "./vm-input-refresh.ts";

const NOW = new Date("2026-12-28T14:25:00Z");
const SUITES = ["resolute", "resolute-updates", "resolute-security"];

function lockWith(packages: Record<string, string>, snapshot = "20261216T120000Z"): LockWithApt {
  return {
    apt: {
      snapshot,
      sources: {
        ubuntu: { suites: SUITES.slice(0, 2), components: ["main", "universe"] },
        ubuntuSecurity: { suites: SUITES.slice(2), components: ["main", "universe"] },
      },
      packages,
    },
  };
}

type Versions = Record<string, Record<string, string>>;

/** A snapshot whose `main` component holds the given versions, by suite, per architecture. */
function snapshotOf(amd64: Versions, arm64: Versions = amd64): { fetcher: Fetch; urls: string[] } {
  const urls: string[] = [];
  const index = (arch: string, suite: string, component: string): Buffer => {
    const packages = component === "main" ? (arch === "amd64" ? amd64 : arm64)[suite] ?? {} : {};
    return gzipSync(Object.entries(packages).map(([name, version]) => `Package: ${name}\nVersion: ${version}\n`).join("\n"));
  };
  const fetcher: Fetch = async (url) => {
    urls.push(url);
    const [, suite, rest] = /\/dists\/([^/]+)\/(.+)$/.exec(url) as RegExpExecArray;
    let body: Buffer;
    if (rest === "InRelease") {
      const lines = ["amd64", "arm64"].flatMap((arch) => ["main", "universe"].map((component) => {
        const bytes = index(arch, suite, component);
        return ` ${createHash("sha256").update(bytes).digest("hex")} ${bytes.length} ${component}/binary-${arch}/Packages.gz`;
      }));
      body = Buffer.from(`Suite: ${suite}\nDate: ${NOW.toUTCString()}\nSHA256:\n${lines.join("\n")}\n`);
    } else {
      const [component, binary] = rest.split("/");
      body = index(binary.replace("binary-", ""), suite, component);
    }
    return { ok: true, status: 200, arrayBuffer: async () => new Uint8Array(body).buffer };
  };
  return { fetcher, urls };
}

const signed: InReleaseVerifier = (bytes) => bytes.toString("utf8");

describe("refreshAptPins", () => {
  test("moves the snapshot and the pins together, reading only that snapshot", async () => {
    const lock = lockWith({ curl: "8.18.0-1ubuntu2.8", zsh: "5.9-8ubuntu3" });
    const { fetcher, urls } = snapshotOf({
      resolute: { curl: "8.18.0-1ubuntu2", zsh: "5.9-8ubuntu3" },
      "resolute-updates": { curl: "8.18.0-1ubuntu2.9" },
      "resolute-security": { curl: "8.18.0-1ubuntu2.10" },
    });

    expect(await refreshAptPins(lock, fetcher, signed, NOW)).toEqual(["curl 8.18.0-1ubuntu2.8 -> 8.18.0-1ubuntu2.10"]);
    expect(lock.apt.snapshot).toBe("20261228T130000Z");
    expect(lock.apt.packages).toEqual({ curl: "8.18.0-1ubuntu2.10", zsh: "5.9-8ubuntu3" });
    expect(urls.every((url) => url.startsWith("https://snapshot.ubuntu.com/ubuntu/20261228T130000Z/dists/"))).toBe(true);
  });

  test("pins the newest version that both architectures have", async () => {
    const lock = lockWith({ curl: "8.18.0-1ubuntu2.8" });
    const { fetcher } = snapshotOf(
      { resolute: { curl: "8.18.0-1ubuntu2.8" }, "resolute-updates": { curl: "8.18.0-1ubuntu2.10" } },
      { resolute: { curl: "8.18.0-1ubuntu2.8" }, "resolute-updates": { curl: "8.18.0-1ubuntu2.9" } },
    );

    expect(await refreshAptPins(lock, fetcher, signed, NOW)).toEqual([]);
    expect(lock.apt.packages.curl).toBe("8.18.0-1ubuntu2.8");
  });

  test.each([
    ["a pin that would move back", { resolute: { curl: "8.18.0-1ubuntu2.7" } }, signed, "would move back"],
    ["a package the snapshot lacks", { resolute: { wget: "1" } }, signed, "has no curl"],
    ["a bad signature", { resolute: { curl: "9" } }, () => { throw new Error("signature check failed"); }, "signature check failed"],
  ] as Array<[string, Versions, InReleaseVerifier, string]>)("refuses %s and leaves the lock unchanged", async (_name, versions, verify, message) => {
    const lock = lockWith({ curl: "8.18.0-1ubuntu2.8" });
    const before = structuredClone(lock);

    await expect(refreshAptPins(lock, snapshotOf(versions).fetcher, verify, NOW)).rejects.toThrow(message);
    expect(lock).toEqual(before);
  });
});

test("the snapshot ID is a finished hour, across a day boundary", () => {
  expect(aptSnapshotId(new Date("2027-01-01T00:10:00Z"))).toBe("20261231T230000Z");
});
