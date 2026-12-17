import fs from "node:fs";
import { describe, expect, test } from "vitest";

import {
  PROXY_VM_PATHS,
  VM_CONTROL_MAX_FILE_BYTES,
  VM_CONTROL_MAX_LINE_BYTES,
  VM_CONTROL_MAX_LIST_ENTRIES,
  VM_CONTROL_MAX_PATH_BYTES,
  VM_CONTROL_MAX_READ_BYTES,
  VM_CONTROL_PROTOCOL_VERSION,
  VM_CONTROL_MAX_HOST_SERVICES,
  isHostServicePortList,
  classifyVmControlRead,
  classifyVmControlWrite,
  generationOfPayloadPath,
  parseVmControlReply,
  parseVmControlRequest,
  serializeVmControlRequest,
  type PutRequest,
} from "./vm-control.ts";

type Vectors = {
  protocol: number;
  limits: Record<string, number>;
  write: {
    allowed: Array<{ path: string; owner: string; mode: string; kind: string; deletable: boolean; bound: boolean }>;
    refused: Array<{ name: string; path: unknown }>;
  };
  read: {
    allowed: Array<{ path: string; root: string; names: string[] }>;
    refused: Array<{ name: string; path: string }>;
  };
  requests: {
    valid: Array<{ name: string; line: unknown }>;
    invalid: Array<{ name: string; line?: unknown; raw?: string; code: string }>;
  };
};

const vectors = JSON.parse(fs.readFileSync(new URL("../fixtures/vm-control.json", import.meta.url), "utf8")) as Vectors;

describe("vm control constants match the shared vectors", () => {
  test("protocol and limits", () => {
    expect(vectors.protocol).toBe(VM_CONTROL_PROTOCOL_VERSION);
    expect(vectors.limits).toEqual({
      maxLineBytes: VM_CONTROL_MAX_LINE_BYTES,
      maxFileBytes: VM_CONTROL_MAX_FILE_BYTES,
      maxReadBytes: VM_CONTROL_MAX_READ_BYTES,
      maxListEntries: VM_CONTROL_MAX_LIST_ENTRIES,
      maxPathBytes: VM_CONTROL_MAX_PATH_BYTES,
    });
  });

  test("every writable path is under the /run tmpfs (the image is read-only)", () => {
    for (const entry of vectors.write.allowed) expect(entry.path.startsWith("/run/")).toBe(true);
    expect(PROXY_VM_PATHS.controlSocket.startsWith(`${PROXY_VM_PATHS.controlDir}/`)).toBe(true);
  });
});

describe("write allowlist (VM-PX-5, SEC-4)", () => {
  test.each(vectors.write.allowed)("allows $path", (entry) => {
    const rule = classifyVmControlWrite(entry.path);
    expect(rule).toBeDefined();
    expect({
      owner: rule?.owner,
      mode: rule?.mode.toString(8).padStart(4, "0"),
      kind: rule?.kind,
      deletable: rule?.deletable,
      bound: rule?.bound,
    }).toEqual({ owner: entry.owner, mode: entry.mode, kind: entry.kind, deletable: entry.deletable, bound: entry.bound });
  });

  test.each(vectors.write.refused)("refuses $name", (entry) => {
    expect(classifyVmControlWrite(entry.path)).toBeUndefined();
  });

  test("only tokens need a binding", () => {
    for (const entry of vectors.write.allowed) expect(entry.bound).toBe(entry.kind === "token");
  });

  test("the generation of a payload path", () => {
    const hex = "c".repeat(64);
    expect(generationOfPayloadPath(`${PROXY_VM_PATHS.effectiveRoot}/generations/${hex}/manifest.json`)).toBe(`sha256:${hex}`);
    expect(generationOfPayloadPath(`${PROXY_VM_PATHS.effectiveRoot}/active.json`)).toBeUndefined();
  });
});

describe("read allowlist (never secrets, the CA key or OAuth state)", () => {
  test.each(vectors.read.allowed)("allows $path", (entry) => {
    expect(classifyVmControlRead(entry.path)).toEqual({ root: entry.root, names: entry.names });
  });

  test.each(vectors.read.refused)("refuses $name", (entry) => {
    expect(classifyVmControlRead(entry.path)).toBeUndefined();
  });

  test("no token or CA file the host writes can be read back", () => {
    for (const entry of vectors.write.allowed.filter((candidate) => candidate.owner === "proxy")) {
      expect(classifyVmControlRead(entry.path)).toBeUndefined();
    }
  });
});

describe("request parsing", () => {
  test.each(vectors.requests.valid)("accepts $name", (entry) => {
    const parsed = parseVmControlRequest(JSON.stringify(entry.line));
    expect("ok" in parsed).toBe(false);
  });

  test.each(vectors.requests.invalid)("refuses $name with $code", (entry) => {
    const parsed = parseVmControlRequest(entry.raw ?? JSON.stringify(entry.line));
    expect(parsed).toMatchObject({ ok: false, code: entry.code });
  });

  test("an oversized put is refused from its text length, before decoding", () => {
    const data = Buffer.alloc(VM_CONTROL_MAX_FILE_BYTES + 3).toString("base64");
    const parsed = parseVmControlRequest(JSON.stringify({ v: 1, op: "put", path: "/run/runfree-proxy-verbose/on", data }));
    expect(parsed).toMatchObject({ ok: false, code: "too-large" });
  });

  test("a put round-trips through the wire form", () => {
    const request: PutRequest = { v: 1, op: "put", path: "/run/runfree-proxy-verbose/on", data: Buffer.from([0, 255, 10]) };
    const line = serializeVmControlRequest(request);
    expect(line.endsWith("\n")).toBe(true);
    expect(line.slice(0, -1)).not.toContain("\n");
    expect(parseVmControlRequest(line.slice(0, -1))).toEqual(request);
  });

  test("reply parsing", () => {
    expect(parseVmControlReply(`{"ok":false,"code":"path-refused","message":"no"}`)).toEqual({ ok: false, code: "path-refused", message: "no" });
    expect(parseVmControlReply(`{"ok":false,"code":"path-refused"}`)).toBeUndefined();
    expect(parseVmControlReply("nope")).toBeUndefined();
    expect(parseVmControlReply(`{"ok":true}`)).toEqual({ ok: true });
  });
});

describe("hostsvc (the bridge's host-service listeners, plan WP2.4)", () => {
  const line = (ports: unknown) => JSON.stringify({ v: VM_CONTROL_PROTOCOL_VERSION, op: "hostsvc", ports });

  test("a strictly increasing port list parses and round-trips", () => {
    const parsed = parseVmControlRequest(line([22, 8080, 65535]));
    expect(parsed).toEqual({ v: VM_CONTROL_PROTOCOL_VERSION, op: "hostsvc", ports: [22, 8080, 65535] });
    expect(parseVmControlRequest(serializeVmControlRequest(parsed as never).trimEnd())).toEqual(parsed);
    expect(parseVmControlRequest(line([]))).toEqual({ v: VM_CONTROL_PROTOCOL_VERSION, op: "hostsvc", ports: [] });
  });

  test.each([
    ["unsorted", [8080, 22]],
    ["repeated", [22, 22]],
    ["zero", [0]],
    ["over 65535", [65536]],
    ["fraction", [80.5]],
    ["string", ["80"]],
    ["negative", [-1]],
  ])("%s ports are refused", (_name, ports) => {
    expect(parseVmControlRequest(line(ports))).toMatchObject({ ok: false, code: "bad-request" });
  });

  test("more than 64 ports or an extra field is refused", () => {
    const many = Array.from({ length: VM_CONTROL_MAX_HOST_SERVICES + 1 }, (_, i) => i + 1);
    expect(parseVmControlRequest(line(many))).toMatchObject({ ok: false, code: "too-large" });
    expect(parseVmControlRequest(JSON.stringify({ v: VM_CONTROL_PROTOCOL_VERSION, op: "hostsvc", ports: [], extra: 1 }))).toMatchObject({ ok: false, code: "bad-request" });
    expect(isHostServicePortList([1, 2, 3])).toBe(true);
  });
});
