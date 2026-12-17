import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { encodeExecStartPayload } from "@runfree/runtime-contracts/vm-exec-frames";
import { afterEach, beforeEach, describe, expect, test } from "vitest";

import { RUNFREE_PLACEHOLDER_VALUE } from "../../../../scripts/services.ts";
import { BASE_AGENT_ENVIRONMENT } from "../runtime/agent-env.ts";
import { sessionContainerTemplateFixture } from "../runtime/session-container.test-harness.ts";
import { projectCaPaths } from "./projectd/proxy-authority.ts";
import { mintTestProjectCa } from "./projectd/proxy-authority.test-harness.ts";
import {
  GUEST_PROXY_CA_DIR,
  guestCaInstall,
  imageConfigPath,
  parseImageConfig,
  PROXY_URL_ENV_NAMES,
  readImageConfig,
  VM_GUEST_HOSTNAME,
  type VmImageConfig,
  vmSessionEnvironment,
  vmSessionExecRequest,
  writeImageConfig,
} from "./session-env.ts";

const IMAGE_ID = `sha256:${"a".repeat(64)}`;
const AGENT_INIT = path.resolve(import.meta.dirname, "../../../vm-runtime/initramfs/agent/agent-init.sh");
const image = (config: unknown = {}): VmImageConfig => parseImageConfig(IMAGE_ID, config);

const SHIM = "http://127.0.0.1:61080";
/** The only names whose value differs from the Docker template's (VM-EX-5). */
const CHANGED = ["ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY", "PROXY_IP", "all_proxy", "http_proxy", "https_proxy"];
/** The only names the VM adds over the Docker template and an empty image env. */
const ADDED = ["HOME", "HOSTNAME", "PATH", "RUNFREE_HOST_SERVICE_RELAY_PROXY_PORT", "RUNFREE_SESSION_READY_PROBE_PORT"];

describe("session env (VM-EX-5, VM-AG-9)", () => {
  test("the proxy URL names are exactly the six *_PROXY names of BASE_AGENT_ENVIRONMENT", () => {
    expect(PROXY_URL_ENV_NAMES).toEqual(["ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY", "all_proxy", "http_proxy", "https_proxy"]);
  });

  test("matches the Docker template env except the documented proxy port, PROXY_IP and added names", () => {
    const docker = sessionContainerTemplateFixture().environment;
    const vm = vmSessionEnvironment(docker, image());
    expect(Object.keys(vm).filter((name) => !(name in docker)).sort()).toEqual(ADDED);
    expect(Object.keys(docker).filter((name) => !(name in vm))).toEqual([]);
    expect(Object.keys(docker).filter((name) => docker[name] !== vm[name]).sort()).toEqual(CHANGED);
    expect(vm).toMatchObject({
      PROXY_IP: "127.0.0.1",
      HTTPS_PROXY: SHIM,
      HTTP_PROXY: SHIM,
      https_proxy: SHIM,
      http_proxy: SHIM,
      ALL_PROXY: SHIM,
      all_proxy: SHIM,
      RUNFREE_SESSION_READY_PROBE_PORT: "61080",
      RUNFREE_HOST_SERVICE_RELAY_PROXY_PORT: "61080",
      HOME: "/home/agent",
      HOSTNAME: VM_GUEST_HOSTNAME,
      PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
      // The CA paths the guest's `install-ca` writes.
      NODE_EXTRA_CA_CERTS: `${GUEST_PROXY_CA_DIR}/proxy-ca.crt`,
      SSL_CERT_FILE: `${GUEST_PROXY_CA_DIR}/ca-bundle.crt`,
    });
    expect(Object.values(vm).some((value) => value.includes(":8080"))).toBe(false);
  });

  test("the Docker template env is unchanged: proxy port 8080 and no VM port names", () => {
    const docker = sessionContainerTemplateFixture().environment;
    for (const name of PROXY_URL_ENV_NAMES) expect(docker[name]).toBe("http://172.31.90.10:8080");
    expect(docker.PROXY_IP).toBe("172.31.90.10");
    expect(docker).not.toHaveProperty("RUNFREE_SESSION_READY_PROBE_PORT");
    expect(docker).not.toHaveProperty("RUNFREE_HOST_SERVICE_RELAY_PROXY_PORT");
    expect(BASE_AGENT_ENVIRONMENT).not.toHaveProperty("RUNFREE_SESSION_READY_PROBE_PORT");
    expect(BASE_AGENT_ENVIRONMENT).not.toHaveProperty("RUNFREE_HOST_SERVICE_RELAY_PROXY_PORT");
  });

  test("image env sits under the template and the overrides; Docker's defaults only fill what nothing sets", () => {
    const docker = sessionContainerTemplateFixture().environment;
    const vm = vmSessionEnvironment(docker, image({
      Env: [
        "PATH=/opt/tool/bin:/usr/bin:/bin",
        "HOME=/home/custom",
        "LANG=C.UTF-8",
        "HTTPS_PROXY=http://attacker.invalid:3128",
        "RUNFREE_HOST_SERVICE_RELAY_PROXY_PORT=8080",
        "GH_TOKEN=ghp_image_baked_secret",
        "TERM=dumb",
      ],
    }));
    expect(vm.PATH).toBe("/opt/tool/bin:/usr/bin:/bin");
    expect(vm.HOME).toBe("/home/custom");
    expect(vm.LANG).toBe("C.UTF-8");
    expect(vm.HTTPS_PROXY).toBe(SHIM);
    expect(vm.RUNFREE_HOST_SERVICE_RELAY_PROXY_PORT).toBe("61080");
    expect(vm.GH_TOKEN).toBe(RUNFREE_PLACEHOLDER_VALUE);
    expect(vm.TERM).toBe(docker.TERM);
  });

  test("no real token value from agent.env or the image reaches the env (SEC-3)", () => {
    // The fixture's agent.env sets GH_TOKEN=raw-secret.
    const vm = vmSessionEnvironment(sessionContainerTemplateFixture().environment, image({ Env: ["GITHUB_TOKEN=ghp_image_secret"] }));
    const serialized = JSON.stringify(vm);
    expect(serialized).not.toContain("raw-secret");
    expect(serialized).not.toContain("ghp_image_secret");
    expect(vm.GH_TOKEN).toBe(RUNFREE_PLACEHOLDER_VALUE);
    expect(vm.GITHUB_TOKEN).toBe(RUNFREE_PLACEHOLDER_VALUE);
  });

  test("the session exec runs as 1000:1000 in the project root, as `--user 1000:1000 --workdir` does, whatever the image says", () => {
    const template = sessionContainerTemplateFixture();
    const request = vmSessionExecRequest(template, image({ User: "root", WorkingDir: "/srv" }), ["/usr/local/libexec/runfree/session-entry", "claude"]);
    expect(request).toMatchObject({ uid: 1000, gid: 1000, cwd: template.workingDirectory, argv: ["/usr/local/libexec/runfree/session-entry", "claude"] });
    expect(request.env).toEqual(vmSessionEnvironment(template.environment, image()));
    expect(() => encodeExecStartPayload({ tty: true, rows: 24, cols: 80, uid: request.uid, gid: request.gid, cwd: request.cwd, env: Object.entries(request.env), argv: request.argv })).not.toThrow();
  });
});

describe("image config (VM-EX-5)", () => {
  test("keeps Env, User and WorkingDir; drops everything else", () => {
    expect(image({ Env: ["B=2", "A=x=y"], User: "1000:1000", WorkingDir: "/workspace", Cmd: ["sh"], Labels: { a: "b" } })).toEqual({
      version: 1,
      imageId: IMAGE_ID,
      env: { A: "x=y", B: "2" },
      user: "1000:1000",
      workingDir: "/workspace",
    });
  });

  test.each([
    ["a short image ID", "sha256:abc", {}],
    ["Env as a string", IMAGE_ID, { Env: "A=1" }],
    ["a non-string Env entry", IMAGE_ID, { Env: [1] }],
    ["an Env entry starting with =", IMAGE_ID, { Env: ["=1"] }],
    ["a NUL in an Env value", IMAGE_ID, { Env: ["A=\u0000"] }],
    ["an Env name with a dot", IMAGE_ID, { Env: ["A.B=1"] }],
    ["an oversized Env value", IMAGE_ID, { Env: [`A=${"x".repeat(33 * 1024)}`] }],
    ["a numeric User", IMAGE_ID, { User: 0 }],
    ["a User with a newline", IMAGE_ID, { User: "agent\n" }],
    ["a WorkingDir with a control character", IMAGE_ID, { WorkingDir: "/work\u001bspace" }],
  ])("refuses %s", (_what, imageId, config) => {
    expect(() => parseImageConfig(imageId, config)).toThrow(/refusing to use the project image/);
  });

  describe("on disk", () => {
    let dir: string;
    beforeEach(() => {
      dir = fs.mkdtempSync(path.join(os.tmpdir(), "rf-session-env-"));
    });
    afterEach(() => {
      fs.rmSync(dir, { recursive: true, force: true });
    });

    test("round-trips next to the disk; a damaged, foreign or linked file reads as missing", () => {
      const file = imageConfigPath(dir, IMAGE_ID);
      expect(file).toBe(path.join(dir, `${"a".repeat(64)}.config.json`));
      expect(readImageConfig(file, IMAGE_ID)).toBeUndefined();
      const config = image({ Env: ["A=1"], User: "agent", WorkingDir: "/w" });
      writeImageConfig(file, path.join(dir, ".tmp"), config);
      expect(readImageConfig(file, IMAGE_ID)).toEqual(config);
      expect(fs.statSync(file).mode & 0o777).toBe(0o600);
      expect(readImageConfig(file, `sha256:${"b".repeat(64)}`)).toBeUndefined();
      fs.writeFileSync(file, JSON.stringify({ ...config, extra: 1 }));
      expect(readImageConfig(file, IMAGE_ID)).toBeUndefined();
      fs.writeFileSync(file, JSON.stringify({ ...config, env: { A: 1 } }));
      expect(readImageConfig(file, IMAGE_ID)).toBeUndefined();
      fs.writeFileSync(file, JSON.stringify({ ...config, env: { "A-B": "1" } }));
      expect(readImageConfig(file, IMAGE_ID)).toBeUndefined();
      const target = path.join(dir, "target.json");
      fs.writeFileSync(target, JSON.stringify(config));
      fs.rmSync(file);
      fs.symlinkSync(target, file);
      expect(readImageConfig(file, IMAGE_ID)).toBeUndefined();
    });
  });
});

describe("guest CA (VM-AG-3)", () => {
  let dir: string;
  let cert: string;
  let key: string;
  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "rf-session-ca-"));
    mintTestProjectCa(dir);
    cert = fs.readFileSync(projectCaPaths(dir).cert, "utf8");
    key = fs.readFileSync(projectCaPaths(dir).key, "utf8");
  });
  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  test("a root exec of `agent-init.sh install-ca` whose stdin is the certificate only", () => {
    const { request, stdin } = guestCaInstall(cert);
    expect(request).toEqual({ argv: ["/run/rf/busybox", "sh", "/run/rf/agent-init.sh", "install-ca"], uid: 0, gid: 0, cwd: "/", env: { PATH: "/run/rf" } });
    const sent = stdin.toString("ascii");
    expect(sent.replace(/\r/g, "")).toBe(`${cert.trim().replace(/\r/g, "")}\n`);
    expect(sent).not.toMatch(/PRIVATE KEY/);
    expect(sent.match(/-----BEGIN /g)).toEqual(["-----BEGIN "]);
  });

  test.each([
    ["the key", () => key],
    ["the certificate followed by the key", () => `${cert}${key}`],
    ["the key followed by the certificate", () => `${key}${cert}`],
    ["two certificates", () => `${cert}${cert}`],
    ["the certificate with trailing text", () => `${cert}note\n`],
    ["garbage between the markers", () => "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"],
    ["an empty string", () => ""],
  ])("refuses %s before building any exec", (_what, input) => {
    expect(() => guestCaInstall(input())).toThrow(/refusing to install the proxy CA/);
  });

  test("refuses a certificate that is not a CA", () => {
    const leafKey = path.join(dir, "leaf.key");
    const leaf = childProcess.execFileSync("openssl", [
      "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", leafKey, "-subj", "/CN=leaf", "-days", "1",
      "-addext", "basicConstraints=critical,CA:FALSE",
    ], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
    expect(() => guestCaInstall(leaf)).toThrow(/not a CA/);
  });

  test("agent-init.sh writes the files the env names and sets the hostname the env names", () => {
    const script = fs.readFileSync(AGENT_INIT, "utf8");
    expect(script).toContain(`$B hostname ${VM_GUEST_HOSTNAME}`);
    expect(script).toContain(`P=${GUEST_PROXY_CA_DIR}`);
    expect(script).toContain('"$P/proxy-ca.crt"');
    expect(script).toContain('"$P/ca-bundle.crt"');
  });
});
