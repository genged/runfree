// Denial probes one proxy replacement does not repeat.
//
// A replacement proves its candidate again before every durable step, about
// nine times. Each proof ran the behavioral denial probes too, and those wait
// out a timeout: a dropped packet has no other answer. They took about 12 s of
// a 16 s launch and could only repeat themselves, because everything Runfree
// controls that decides their outcome is read again in the same proof (the
// host's own firewall is not):
//
//   read in every proof                         probed once per key
//   proxy id, start time, pid                   uid 1001: DNS, nft, routes, gateway
//   nftables shape, both routes, gateway   -->  root: approved gateway ports
//   both networks, helper image, ports          agent position: every denial probe
//
// The same rule already decides a warm launch (`warm-proof.ts`). This one is
// narrower: it lives in memory, for one replacement, under one held lifecycle
// lock. Any changed input, a new lock, or a proof that found an issue runs the
// probes again.

import crypto from "node:crypto";

import { isRecord, stableJson } from "../strict-primitives.ts";

export class ProvedDenials {
  private readonly keys = new Set<string>();

  /** `lockOwner` names the lifecycle lock held now; a proof made under another lock never counts. */
  constructor(private readonly lockOwner: () => string) {}

  key(inputs: unknown): string {
    return crypto.createHash("sha256").update(stableJson([this.lockOwner(), inputs])).digest("hex");
  }

  has(key: string | undefined): boolean {
    return key !== undefined && this.keys.has(key);
  }

  /** Records a proof whose probes ran and that found no issue at all. */
  record(key: string | undefined): void {
    if (key !== undefined) this.keys.add(key);
  }
}

/** The nft table with every set's element list removed: the shape, not the members. */
export function nftRulesetShapeSha256(rawJson: string): string | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return undefined;
  }
  if (!isRecord(parsed) || !Array.isArray(parsed.nftables)) return undefined;
  const statements = parsed.nftables.map((statement: unknown) => {
    if (!isRecord(statement) || !isRecord(statement.set)) return statement;
    const { elem: _members, ...set } = statement.set;
    return { ...statement, set };
  });
  return `sha256:${crypto.createHash("sha256").update(stableJson({ nftables: statements })).digest("hex")}`;
}
