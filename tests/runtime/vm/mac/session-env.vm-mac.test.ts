// Session env and in-guest setup on macOS, live (VM runtime spec VM-AG-3,
// VM-EX-5, D11; plan phase M, M1): session-env.vm.test.ts's assertions on an
// agent VM that rf-vz runs: the guest's hostname and hosts file, the proxy CA
// install over a root exec, and a session-env command as uid 1000 whose HTTP
// proxy env reaches the host through the shim on 61080 (the guest's rf.net).

import fs from "node:fs";
import path from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { sessionContainerTemplateFixture } from "../../../../packages/cli/src/runtime/session-container.test-harness.ts";
import type { MuxStream } from "../../../../packages/cli/src/vm/mux.ts";
import { projectCaPaths } from "../../../../packages/cli/src/vm/projectd/proxy-authority.ts";
import { mintTestProjectCa } from "../../../../packages/cli/src/vm/projectd/proxy-authority.test-harness.ts";
import { guestCaInstall, parseImageConfig, VM_GUEST_HOSTNAME, vmSessionExecRequest } from "../../../../packages/cli/src/vm/session-env.ts";
import { GUEST_BUSYBOX } from "../fixture.ts";
import { leftoverMacFixtureState, type MacAgentVm, MacVmFixture } from "./mac-fixture.ts";

const fixture = MacVmFixture.create();
const ROOT = { uid: 0, gid: 0 } as const;
const text = (b: Buffer) => b.toString("utf8");

/** Every guest-opened egress stream: one HTTP request head in, a fixed `200 ok` out. */
const proxyHeads: string[] = [];
function fakeProxy(stream: MuxStream): void {
  let head = "";
  stream.on("data", (chunk: Buffer) => {
    head += chunk.toString("latin1");
    if (!head.includes("\r\n\r\n")) return;
    proxyHeads.push(head);
    stream.end("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
  });
  stream.on("error", () => {});
}

let vm: MacAgentVm;
let caDir: string;
beforeAll(async () => {
  // Under the fixture root, so dispose() removes it with everything else.
  caDir = path.join(fixture.root, "ca");
  fs.mkdirSync(caDir, { mode: 0o700 });
  mintTestProjectCa(caDir);
  vm = await fixture.boot({ onNetOpen: fakeProxy });
});
afterAll(async () => {
  await fixture.disposeVms();
  expect(leftoverMacFixtureState()).toEqual([]);
});

describe("agent init (VM-AG-3)", () => {
  test("sets the hostname and a hosts file that resolves localhost", async () => {
    const r = await vm.sh("hostname; cat /etc/hostname; cat /etc/hosts");
    expect(r.status).toBe(0);
    expect(text(r.stdout)).toBe(`${VM_GUEST_HOSTNAME}\n${VM_GUEST_HOSTNAME}\n127.0.0.1\tlocalhost ${VM_GUEST_HOSTNAME}\n::1\tlocalhost ip6-localhost ip6-loopback\n`);
  });

  test("install-ca writes the proxy CA and a bundle of the image roots then the CA; no key crosses", async () => {
    const cert = fs.readFileSync(projectCaPaths(caDir).cert, "utf8");
    const { request, stdin } = guestCaInstall(cert);
    // The test image has no roots of its own: give it some, as a real image's ca-certificates does.
    expect((await vm.sh("mkdir -p /etc/ssl/certs && echo IMAGE-ROOTS > /etc/ssl/certs/ca-certificates.crt", ROOT)).status).toBe(0);
    const installed = await vm.exec(request.argv, { ...request, stdin: stdin.toString("ascii") });
    expect(text(installed.stderr)).toBe("");
    expect(installed.status).toBe(0);
    const r = await vm.sh("cat /etc/proxy-ca/proxy-ca.crt; echo @@; cat /etc/proxy-ca/ca-bundle.crt; echo @@; ls -ln /etc/proxy-ca");
    const [ca, bundle, listing] = text(r.stdout).split("@@\n");
    expect(ca).toBe(stdin.toString("ascii"));
    expect(bundle).toBe(`IMAGE-ROOTS\n\n${stdin.toString("ascii")}`);
    expect(listing).toMatch(/-rw-r--r-- +1 0 +0 .* ca-bundle\.crt\n/);
    expect(listing).toMatch(/-rw-r--r-- +1 0 +0 .* proxy-ca\.crt\n/);
    const all = await vm.sh("cat /etc/proxy-ca/*", ROOT);
    expect(text(all.stdout)).not.toMatch(/PRIVATE KEY/);
  });

  test("install-ca with no certificate on stdin fails", async () => {
    const { request } = guestCaInstall(fs.readFileSync(projectCaPaths(caDir).cert, "utf8"));
    expect((await vm.exec(request.argv, { ...request, stdin: "not a certificate\n" })).status).not.toBe(0);
  });
});

describe("session env (VM-EX-5)", () => {
  test("a session command runs as 1000:1000 in the project root with the session env; its proxy env reaches the shim on 61080", async () => {
    const template = sessionContainerTemplateFixture();
    const image = parseImageConfig(`sha256:${"a".repeat(64)}`, { Env: ["LANG=C.UTF-8"] });
    const request = vmSessionExecRequest(template, image, [
      GUEST_BUSYBOX, "sh", "-c",
      `${GUEST_BUSYBOX} id -u; ${GUEST_BUSYBOX} id -g; ${GUEST_BUSYBOX} pwd; ${GUEST_BUSYBOX} env | ${GUEST_BUSYBOX} sort; echo @@; ${GUEST_BUSYBOX} wget -q -O - http://example.invalid/wp3.2`,
    ]);
    expect((await vm.sh(`mkdir -p '${template.workingDirectory}'`, ROOT)).status).toBe(0);
    proxyHeads.length = 0;
    const r = await vm.exec(request.argv, request);
    expect(text(r.stderr)).toBe("");
    expect(r.status).toBe(0);
    const [identity, fetched] = text(r.stdout).split("@@\n");
    const lines = (identity ?? "").split("\n").filter(Boolean);
    expect(lines.slice(0, 3)).toEqual(["1000", "1000", template.workingDirectory]);
    const env = Object.fromEntries(lines.slice(3).map((line) => [line.slice(0, line.indexOf("=")), line.slice(line.indexOf("=") + 1)]));
    // busybox sh adds PWD, SHLVL and its own OLDPWD-less set; everything we sent arrives as sent.
    for (const [name, value] of Object.entries(request.env)) expect(env[name], name).toBe(value);
    expect(Object.keys(env).filter((name) => !(name in request.env)).sort()).toEqual(["PWD", "SHLVL"]);
    expect(fetched).toBe("ok");
    expect(proxyHeads).toHaveLength(1);
    expect(proxyHeads[0]).toMatch(/^GET http:\/\/example\.invalid\/wp3\.2 HTTP\/1\.1\r\n/);
  });
});
