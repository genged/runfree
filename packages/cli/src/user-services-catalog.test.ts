import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, test } from "vitest";

import { RUNFREE_PLACEHOLDER_VALUE, SERVICES } from "../../../scripts/services.ts";
import {
  agentEnvOwnedByUserServices,
  canonicalUserServiceId,
  combinedServiceRegistry,
  destinationPathForUserService,
  displayUserServicePath,
  isPlaceholderValue,
  loadUserServiceCatalog,
  lookupUserService,
  metadataPathForUserService,
  readAndValidateUserServiceFile,
  readUserServiceImportSource,
  removeUserServiceDefinition,
  userDefinitionToService,
  userServiceDigest,
  userServicesDir,
  validateUserServiceDefinitionObject,
  writeUserServiceDefinition,
  type UserServiceDefinitionJson,
} from "./user-services.ts";

const MAX_BYTES = 512 * 1024;

// Small valid-definition builder (kept local on purpose; see SPEC).
function def(id = "user-acme", extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schemaVersion: 1,
    id,
    label: "Acme",
    revision: 1,
    hosts: [{ host: `api.${id}.test` }],
    explanations: ["Acme API access for tests"],
    ...extra,
  };
}

function credential(id: string, agentEnv: string[], extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    tokenDescription: "Acme API token",
    agentEnv,
    credentials: [{ host: `api.${id}.test`, header: "Authorization", scheme: "bearer" }],
    ...extra,
  };
}

function withCredential(id: string, agentEnv: string[]): Record<string, unknown> {
  return def(id, { credential: credential(id, agentEnv) });
}

function withParameter(id: string, envVar: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return def(id, { parameters: [{ key: "region", envVar, description: "Region name" }], ...extra });
}

let root: string;
let project: string;
let servicesDir: string;
let env: NodeJS.ProcessEnv;

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-user-svc-catalog-")));
  project = path.join(root, "project");
  fs.mkdirSync(project);
  servicesDir = path.join(root, "services");
  env = {
    HOME: path.join(root, "home"),
    XDG_CONFIG_HOME: path.join(root, "xdg"),
    RUNFREE_USER_SERVICES_DIR: servicesDir,
    RUNFREE_TEST_FAKE_DOCKER: "1",
  };
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

function put(name: string, content: unknown, dir = servicesDir): string {
  const filePath = path.join(dir, name);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, typeof content === "string" ? content : JSON.stringify(content));
  return filePath;
}

function bigDefinitionText(id: string): string {
  const text = JSON.stringify(def(id));
  return text + " ".repeat(MAX_BYTES + 1 - text.length);
}

describe("B1 loadUserServiceCatalog", () => {
  test("a missing services dir gives an empty catalog", () => {
    expect(loadUserServiceCatalog(project, env)).toEqual({ services: {}, invalid: [], dir: servicesDir });
  });

  test("a services path that is a regular file is not treated as missing", () => {
    put("placeholder", "x", root);
    fs.renameSync(path.join(root, "placeholder"), servicesDir);
    expect(() => loadUserServiceCatalog(project, env)).toThrow(/ENOTDIR/);
  });

  test("loads valid files keyed by id with a digest; skips metadata; reports invalid files sorted by id", () => {
    const aPath = put("user-a.json", def("user-a"));
    put("user-b.json", def("user-b"));
    put("user-a.meta.json", "not json");
    put(path.join(".metadata", "user-a.json"), "not json");
    put("notes.txt", "ignored");
    put("user-zz-badjson.json", "{ nope");
    put("user-mismatch.json", def("user-other"));
    const target = put("elsewhere.json", def("user-link"), path.join(root, "outside"));
    fs.symlinkSync(target, path.join(servicesDir, "user-link.json"));
    fs.mkdirSync(path.join(servicesDir, "user-dir.json"));
    put("user-big.json", bigDefinitionText("user-big"));
    // Collision-invalid entries are appended after file errors, so sorting is observable.
    put("user-aa-curated.json", withCredential("user-aa-curated", ["GH_TOKEN"]));

    const catalog = loadUserServiceCatalog(project, env);
    expect(Object.keys(catalog.services).sort()).toEqual(["user-a", "user-b"]);
    const a = catalog.services["user-a"];
    if (!a) throw new Error("user-a did not load");
    expect(a.path).toBe(aPath);
    expect(a.svc.id).toBe("user-a");
    expect(a.digest).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(a.digest).toBe(userServiceDigest(a.definition));

    expect(catalog.invalid.map((entry) => entry.id)).toEqual([
      "user-aa-curated",
      "user-big",
      "user-dir",
      "user-link",
      "user-mismatch",
      "user-zz-badjson",
    ]);
    const expected: Array<[string, string]> = [
      ["user-aa-curated", "collides with a curated service"],
      ["user-big", "too large"],
      ["user-dir", "must be a regular file"],
      ["user-link", "must be a regular file"],
      ["user-mismatch", "id user-other must match filename stem user-mismatch"],
      ["user-zz-badjson", "invalid JSON"],
    ];
    expect(catalog.invalid).toEqual(expected.map(([id, reason]) => ({
      id,
      path: path.join(servicesDir, `${id}.json`),
      reason: expect.stringContaining(reason),
    })));
  });
});

describe("B2 env collisions", () => {
  test("curated credential env and curated parameter env are invalid", () => {
    put("user-cred.json", withCredential("user-cred", ["GH_TOKEN"]));
    put("user-param.json", withParameter("user-param", "APPLE_ADS_CLIENT_ID"));
    put("user-ok.json", withCredential("user-ok", ["OK_TOKEN"]));
    const catalog = loadUserServiceCatalog(project, env);
    expect(Object.keys(catalog.services)).toEqual(["user-ok"]);
    expect(catalog.invalid).toEqual([
      { id: "user-cred", path: path.join(servicesDir, "user-cred.json"), reason: "agent env GH_TOKEN collides with a curated service" },
      { id: "user-param", path: path.join(servicesDir, "user-param.json"), reason: "agent env APPLE_ADS_CLIENT_ID collides with a curated service" },
    ]);
  });

  test("two user services owning one env are both invalid; an unrelated one loads", () => {
    put("user-a.json", withCredential("user-a", ["SHARED_TOKEN"]));
    put("user-b.json", withParameter("user-b", "SHARED_TOKEN"));
    put("user-c.json", withCredential("user-c", ["C_TOKEN"]));
    put("user-d.json", def("user-d", {
      credential: credential("user-d", ["D_TOKEN"]),
      parameters: [{ key: "region", envVar: "D_REGION", description: "Region name" }],
    }));
    put("user-e.json", withParameter("user-e", "E_REGION"));
    const catalog = loadUserServiceCatalog(project, env);
    expect(Object.keys(catalog.services).sort()).toEqual(["user-c", "user-d", "user-e"]);
    expect(catalog.invalid.map((entry) => [entry.id, entry.reason])).toEqual([
      ["user-a", "agent env SHARED_TOKEN collides with another user-defined service"],
      ["user-b", "agent env SHARED_TOKEN collides with another user-defined service"],
    ]);

    // Credential agentEnv of valid services only: no parameter envVars, no invalid ones.
    expect([...agentEnvOwnedByUserServices(project, env)].sort()).toEqual(["C_TOKEN", "D_TOKEN"]);

    const loaded = lookupUserService(project, env, "user-c");
    expect(loaded).toEqual(catalog.services["user-c"]);
    expect(lookupUserService(project, env, "user-a")).toEqual(catalog.invalid[0]);
    expect(lookupUserService(project, env, "user-missing")).toBeUndefined();
    expect(lookupUserService(project, env, "github")).toBeUndefined();

    const registry = combinedServiceRegistry(project, env);
    expect(Object.keys(registry).sort()).toEqual([...Object.keys(SERVICES), "user-c", "user-d", "user-e"].sort());
    expect(registry["user-c"]).toEqual(catalog.services["user-c"]?.svc);
    expect(registry["user-a"]).toBeUndefined();
  });
});

describe("B3 userServicesDir", () => {
  test("the override is test-only", () => {
    expect(() => userServicesDir(project, { RUNFREE_USER_SERVICES_DIR: servicesDir })).toThrow("test-only");
    expect(() => loadUserServiceCatalog(project, { ...env, RUNFREE_TEST_FAKE_DOCKER: "0" })).toThrow("test-only");
  });

  test("a dir inside the project is refused, also through a symlink", () => {
    expect(() => userServicesDir(project, { ...env, RUNFREE_USER_SERVICES_DIR: path.join(project, "svc") }))
      .toThrow("user services directory must be outside the project: svc");
    expect(() => userServicesDir(project, { ...env, RUNFREE_USER_SERVICES_DIR: project }))
      .toThrow("must be outside the project: .");
    fs.mkdirSync(path.join(project, "inner"));
    const link = path.join(root, "link");
    fs.symlinkSync(path.join(project, "inner"), link);
    expect(() => userServicesDir(project, { ...env, RUNFREE_USER_SERVICES_DIR: path.join(link, "services") }))
      .toThrow("must be outside the project");
  });

  test("without the override it resolves under XDG_CONFIG_HOME", () => {
    const xdg = path.join(root, "xdg");
    expect(userServicesDir(project, { XDG_CONFIG_HOME: xdg })).toBe(path.join(xdg, "runfree", "services"));
    expect(userServicesDir(project, { XDG_CONFIG_HOME: xdg, RUNFREE_USER_SERVICES_DIR: "  ", RUNFREE_TEST_FAKE_DOCKER: "1" }))
      .toBe(path.join(xdg, "runfree", "services"));
    expect(userServicesDir(project, env)).toBe(servicesDir);
  });
});

describe("B4 write and remove", () => {
  const definition = validateUserServiceDefinitionObject(def("user-acme")).definition;

  test("creates the file 0600 in a new 0700 dir; refuses existing without replace; replaces with replace", () => {
    const written = writeUserServiceDefinition(project, env, definition, { replace: false });
    expect(written).toBe(path.join(servicesDir, "user-acme.json"));
    expect(written).toBe(destinationPathForUserService(project, env, "user-acme"));
    expect(fs.statSync(written).mode & 0o777).toBe(0o600);
    expect(fs.statSync(servicesDir).mode & 0o777).toBe(0o700);
    expect(JSON.parse(fs.readFileSync(written, "utf8"))).toEqual(definition);
    expect(fs.readdirSync(servicesDir)).toEqual(["user-acme.json"]);

    const before = fs.readFileSync(written, "utf8");
    const changed = { ...definition, revision: 2 };
    expect(() => writeUserServiceDefinition(project, env, changed, { replace: false })).toThrow("already exists; pass --replace");
    expect(fs.readFileSync(written, "utf8")).toBe(before);

    writeUserServiceDefinition(project, env, changed, { replace: true });
    expect(JSON.parse(fs.readFileSync(written, "utf8"))).toEqual(changed);
    expect(loadUserServiceCatalog(project, env).services["user-acme"]?.definition.revision).toBe(2);
  });

  test("refuses a symlink or directory destination even with replace", () => {
    const target = put("target.json", "original", path.join(root, "outside"));
    fs.mkdirSync(servicesDir);
    fs.symlinkSync(target, path.join(servicesDir, "user-acme.json"));
    expect(() => writeUserServiceDefinition(project, env, definition, { replace: true })).toThrow("exists and is not a regular file");
    expect(fs.readFileSync(target, "utf8")).toBe("original");
    expect(fs.lstatSync(path.join(servicesDir, "user-acme.json")).isSymbolicLink()).toBe(true);

    fs.unlinkSync(path.join(servicesDir, "user-acme.json"));
    fs.mkdirSync(path.join(servicesDir, "user-acme.json"));
    expect(() => writeUserServiceDefinition(project, env, definition, { replace: true })).toThrow("exists and is not a regular file");
    expect(fs.lstatSync(path.join(servicesDir, "user-acme.json")).isDirectory()).toBe(true);
  });

  test("writes provenance metadata; remove deletes definition and metadata", () => {
    const provenance = { importedFrom: "/tmp/acme.json", importedAt: "2026-12-05T00:00:00.000Z", digest: "sha256:abc" };
    writeUserServiceDefinition(project, env, definition, { replace: false, provenance });
    const metaPath = metadataPathForUserService(project, env, "user-acme");
    expect(metaPath).toBe(path.join(servicesDir, ".metadata", "user-acme.json"));
    expect(JSON.parse(fs.readFileSync(metaPath, "utf8"))).toEqual(provenance);
    expect(fs.statSync(metaPath).mode & 0o777).toBe(0o600);
    // Metadata is not a definition.
    expect(Object.keys(loadUserServiceCatalog(project, env).services)).toEqual(["user-acme"]);

    expect(removeUserServiceDefinition(project, env, "user-acme")).toEqual({ removed: true, path: path.join(servicesDir, "user-acme.json") });
    expect(fs.existsSync(path.join(servicesDir, "user-acme.json"))).toBe(false);
    expect(fs.existsSync(metaPath)).toBe(false);
  });

  test("remove: missing id is not removed; absent metadata is fine", () => {
    expect(removeUserServiceDefinition(project, env, "user-none")).toEqual({ removed: false, path: path.join(servicesDir, "user-none.json") });
    writeUserServiceDefinition(project, env, definition, { replace: false });
    expect(removeUserServiceDefinition(project, env, "user-acme").removed).toBe(true);
    expect(fs.readdirSync(servicesDir)).toEqual([]);
  });

  test("remove refuses a symlink or directory destination and deletes nothing", () => {
    const target = put("target.json", JSON.stringify(def("user-acme")), path.join(root, "outside"));
    const provenance = { importedFrom: "/tmp/acme.json", importedAt: "2026-12-05T00:00:00.000Z", digest: "sha256:abc" };
    writeUserServiceDefinition(project, env, definition, { replace: false, provenance });
    const meta = metadataPathForUserService(project, env, "user-acme");
    const dest = path.join(servicesDir, "user-acme.json");
    fs.unlinkSync(dest);
    fs.symlinkSync(target, dest);
    expect(() => removeUserServiceDefinition(project, env, "user-acme")).toThrow("exists and is not a regular file");
    expect(fs.lstatSync(dest).isSymbolicLink()).toBe(true);
    expect(fs.existsSync(target)).toBe(true);
    expect(fs.existsSync(meta)).toBe(true);

    fs.unlinkSync(dest);
    fs.mkdirSync(dest);
    expect(() => removeUserServiceDefinition(project, env, "user-acme")).toThrow("exists and is not a regular file");
    expect(fs.lstatSync(dest).isDirectory()).toBe(true);
    expect(fs.existsSync(meta)).toBe(true);
  });
});

describe("B5 import source", () => {
  test("returns the exact text and definition without a filename/id match", () => {
    const text = `${JSON.stringify(def("user-acme"), null, 4)}\n`;
    const filePath = put("some-download.txt", text, path.join(root, "downloads"));
    const result = readUserServiceImportSource(filePath);
    expect(result.text).toBe(text);
    expect(result.loaded.path).toBe(filePath);
    expect(result.loaded.definition.id).toBe("user-acme");
    expect(result.loaded.svc.id).toBe("user-acme");
    expect(result.loaded.digest).toBe(userServiceDigest(result.loaded.definition));
  });

  test("refuses symlink, directory, oversize file, and invalid JSON", () => {
    const dir = path.join(root, "downloads");
    const real = put("real.json", def("user-acme"), dir);
    fs.symlinkSync(real, path.join(dir, "link.json"));
    expect(() => readUserServiceImportSource(path.join(dir, "link.json"))).toThrow("definition file must be a regular file");
    fs.mkdirSync(path.join(dir, "a-dir.json"));
    expect(() => readUserServiceImportSource(path.join(dir, "a-dir.json"))).toThrow("definition file must be a regular file");
    const big = put("big.json", bigDefinitionText("user-acme"), dir);
    expect(() => readUserServiceImportSource(big)).toThrow("definition file is too large");
    // Exactly at the limit is still readable.
    const atLimit = put("at-limit.json", bigDefinitionText("user-acme").slice(0, MAX_BYTES), dir);
    expect(readUserServiceImportSource(atLimit).loaded.definition.id).toBe("user-acme");
    const bad = put("bad.json", "{", dir);
    expect(() => readUserServiceImportSource(bad)).toThrow("invalid JSON");
  });

  test("readAndValidateUserServiceFile refuses .meta.json and non-.json names", () => {
    const meta = put("user-acme.meta.json", def("user-acme"));
    const txt = put("user-acme.txt", def("user-acme"));
    expect(() => readAndValidateUserServiceFile(meta)).toThrow("definition filename must be <id>.json");
    expect(() => readAndValidateUserServiceFile(txt)).toThrow("definition filename must be <id>.json");
  });
});

describe("B6 field refusals", () => {
  const id = "user-acme";
  const host = `api.${id}.test`;
  const cred = (extra: Record<string, unknown>) => def(id, { credential: { ...credential(id, ["ACME_TOKEN"]), ...extra } });
  const policy = (extra: Record<string, unknown>) => cred({ credentials: [{ host, header: "Authorization", scheme: "bearer", ...extra }] });
  const param = (entry: unknown) => def(id, { parameters: [entry] });
  const broadExplanation = "x".repeat(20);

  test.each<[string, unknown, string]>([
    ["non-object definition", [], "definition must be a JSON object"],
    ["schemaVersion 2", def(id, { schemaVersion: 2 }), "schemaVersion must be 1"],
    ["non-string id", def(id, { id: 7 }), "id must be a string"],
    ["revision 0", def(id, { revision: 0 }), "revision must be an integer >= 1"],
    ["revision 1.5", def(id, { revision: 1.5 }), "revision must be an integer >= 1"],
    ["revision string", def(id, { revision: "1" }), "revision must be an integer >= 1"],
    ["label over 80 chars", def(id, { label: "L".repeat(81) }), "label must be at most 80 characters"],
    ["empty label", def(id, { label: "   " }), "label must be non-empty"],
    ["empty hosts", def(id, { hosts: [] }), "hosts must be a non-empty array"],
    ["hosts not array", def(id, { hosts: "x" }), "hosts must be a non-empty array"],
    ["duplicate hosts", def(id, { hosts: [{ host }, { host }] }), "hosts must be unique"],
    ["host not object", def(id, { hosts: ["api.acme.test"] }), "hosts[0] must be an object"],
    ["host unknown key", def(id, { hosts: [{ host, port: 443 }] }), "hosts[0]: unknown key port"],
    ["host not string", def(id, { hosts: [{ host: 7 }] }), "hosts[0].host must be a string"],
    ["host invalid", def(id, { hosts: [{ host: "bad host" }] }), "hosts[0].host: expected fully-qualified hostname"],
    ["host upper case", def(id, { hosts: [{ host: "API.acme.test" }] }), "hosts[0].host must be stored as exact normalized hostname api.acme.test"],
    ["host trailing dot", def(id, { hosts: [{ host: "api.acme.test." }] }), "hosts[0].host: hostnames must not end with a dot"],
    ["broad false", def(id, { hosts: [{ host, broad: false }] }), "hosts[0].broad, when present, must be true"],
    ["broad without explanation", def(id, { hosts: [{ host, broad: true }] }), "hosts[0].explanation is required for broad hosts"],
    ["empty explanations", def(id, { explanations: [] }), "explanations must be a non-empty array"],
    ["blank explanation", def(id, { explanations: [" "] }), "explanations[0] must be non-empty"],
    ["detect not array", def(id, { detect: "package.json" }), "detect must be an array"],
    ["detect entry not object", def(id, { detect: ["x"] }), "detect[0] must be an object"],
    ["detect unknown key", def(id, { detect: [{ kind: "file", path: "x", glob: true }] }), "detect[0]: unknown key glob"],
    ["detect kind dir", def(id, { detect: [{ kind: "dir", path: "x" }] }), "detect[0].kind must be file"],
    ["detect path with slash", def(id, { detect: [{ kind: "file", path: "a/b" }] }), "detect[0].path must be a root-level basename"],
    ["detect path with backslash", def(id, { detect: [{ kind: "file", path: "a\\b" }] }), "detect[0].path must be a root-level basename"],
    ["detect path ..", def(id, { detect: [{ kind: "file", path: ".." }] }), "detect[0].path must be a root-level basename"],
    ["detect path .", def(id, { detect: [{ kind: "file", path: "." }] }), "detect[0].path must be a root-level basename"],
    ["detect path containing ..", def(id, { detect: [{ kind: "file", path: "a..b" }] }), "detect[0].path must be a root-level basename"],
    ["credential not object", def(id, { credential: "x" }), "credential must be an object"],
    ["credential unknown key", cred({ tokenName: "x" }), "credential: unknown key tokenName"],
    ["credential missing agentEnv", cred({ agentEnv: undefined }), "credential.agentEnv must be a non-empty array"],
    ["credential empty agentEnv", cred({ agentEnv: [] }), "credential.agentEnv must be a non-empty array"],
    ["credential invalid env name", cred({ agentEnv: ["1BAD"] }), "credential.agentEnv[0] is not a valid env name"],
    ["credential duplicate agentEnv", cred({ agentEnv: ["A_TOKEN", "A_TOKEN"] }), "credential.agentEnv contains duplicate names"],
    ["credential empty credentials", cred({ credentials: [] }), "credential.credentials must be a non-empty array"],
    ["credential policy not object", cred({ credentials: ["x"] }), "credential.credentials[0] must be an object"],
    ["credential host not string", policy({ host: 1 }), "credential.credentials[0].host must be a string"],
    ["credential host invalid", policy({ host: "bad host" }), "credential.credentials[0].host: expected fully-qualified hostname"],
    ["credential host upper case", policy({ host: "API.user-acme.test" }), "credential.credentials[0].host must be stored as exact normalized hostname"],
    ["credential unknown scheme", policy({ scheme: "digest" }), "credential.credentials[0].scheme must be one of"],
    ["credential basic without username", policy({ scheme: "basic" }), "username is required with scheme basic"],
    ["credential username with bearer", policy({ username: "u" }), "username is valid only with scheme basic"],
    ["credential unknown protocol", policy({ protocol: "ssh" }), "credential.credentials[0].protocol must be one of"],
    ["credential pathPrefix not string", policy({ pathPrefix: 1 }), "credential.credentials[0].pathPrefix must be a string"],
    ["credential invalid pathPrefix", policy({ pathPrefix: "no-slash" }), "credential.credentials[0].pathPrefix: pathPrefix must start with /"],
    ["parameters not array", def(id, { parameters: "x" }), "parameters must be an array"],
    ["parameter not object", param("x"), "parameters[0] must be an object"],
    ["parameter unknown key", param({ key: "k", envVar: "K_ENV", description: "d", oauthField: "x" }), "parameters[0]: unknown key oauthField"],
    ["parameter runtime-owned envVar", param({ key: "k", envVar: "HTTPS_PROXY", description: "d" }), "parameters[0].envVar HTTPS_PROXY is runtime-owned"],
    ["neverAutoSuggest non-boolean", def(id, { neverAutoSuggest: "yes" }), "neverAutoSuggest must be a boolean"],
    ["credential host outside hosts (shared validator)",def(id, { credential: credential(id, ["ACME_TOKEN"], { credentials: [{ host: "other.test", header: "Authorization", scheme: "bearer" }] }) }), "user-acme: credential host other.test must be a service host"],
  ])("refuses %s", (_name, raw, message) => {
    expect(() => validateUserServiceDefinitionObject(raw)).toThrow(message);
  });

  test("broad host explanation has a 20-character minimum", () => {
    // The refusal wording for this case is misleading (see EVIDENCE possible bug 3), so the
    // length rule is pinned by the 19/20 boundary instead of by message text.
    const broad = (explanation: string) => def(id, { hosts: [{ host, broad: true, explanation }] });
    expect(() => validateUserServiceDefinitionObject(broad("x".repeat(19)))).toThrow(/^hosts\[0\]\.explanation /);
    expect(validateUserServiceDefinitionObject(broad(broadExplanation)).definition.hosts).toEqual([
      { host, broad: true, explanation: broadExplanation },
    ]);
  });

  test("acceptance shape: empty optionals and neverAutoSuggest false are dropped; tokenName is the id", () => {
    const plain = validateUserServiceDefinitionObject(def(id, { detect: [], parameters: [], neverAutoSuggest: false }));
    expect(plain.definition).toEqual(def(id));
    expect(Object.keys(plain.definition)).not.toContain("neverAutoSuggest");
    expect(plain.svc.detect).toEqual([]);

    const full = validateUserServiceDefinitionObject(def(id, {
      label: "  Acme  ",
      hosts: [
        { host, explanation: " main API " },
        { host: `cdn.${id}.test`, broad: true, explanation: broadExplanation },
      ],
      detect: [{ kind: "file", path: "acme.toml" }],
      credential: credential(id, ["ACME_TOKEN"], { credentials: [{ host, header: "Authorization", scheme: "bearer", pathPrefix: "/v1/" }] }),
      parameters: [{ key: "region", envVar: "ACME_REGION", description: "Region", pattern: "^[a-z]+$", example: "eu" }],
      neverAutoSuggest: true,
    }));
    expect(full.definition.label).toBe("Acme");
    expect(full.definition.hosts).toEqual([
      { host, explanation: "main API" },
      { host: `cdn.${id}.test`, broad: true, explanation: broadExplanation },
    ]);
    expect(full.definition.neverAutoSuggest).toBe(true);
    expect(full.svc.neverAutoSuggest).toBe(true);
    expect(full.svc.detect).toEqual([{ kind: "file", path: "acme.toml" }]);
    expect(full.svc.parameters).toEqual([{ key: "region", envVar: "ACME_REGION", description: "Region", pattern: "^[a-z]+$", example: "eu" }]);
    expect(full.svc.credential?.tokenName).toBe(id);
    expect(full.svc.credential?.agentEnv).toEqual(["ACME_TOKEN"]);
    expect(userDefinitionToService(full.definition as UserServiceDefinitionJson)).toEqual(full.svc);
  });
});

describe("B7 helpers", () => {
  test("canonicalUserServiceId", () => {
    expect(canonicalUserServiceId("  Acme ")).toBe("user-acme");
    expect(canonicalUserServiceId("USER-Acme")).toBe("user-acme");
    expect(canonicalUserServiceId("user-acme")).toBe("user-acme");
    expect(canonicalUserServiceId("users")).toBe("user-users");
  });

  test("displayUserServicePath", () => {
    const home = { HOME: "/home/user" };
    expect(displayUserServicePath("/home/user/.config/runfree/services/user-a.json", home)).toBe("~/.config/runfree/services/user-a.json");
    expect(displayUserServicePath("/home/user", home)).toBe("/home/user");
    expect(displayUserServicePath("/home/userx/a.json", home)).toBe("/home/userx/a.json");
    expect(displayUserServicePath("/etc/a.json", home)).toBe("/etc/a.json");
    // Without HOME in env it falls back to the OS home dir (computed only; nothing is read).
    expect(displayUserServicePath(path.join(os.homedir(), "a.json"), {})).toBe("~/a.json");
  });

  test("isPlaceholderValue", () => {
    expect(isPlaceholderValue(RUNFREE_PLACEHOLDER_VALUE)).toBe(true);
    expect(isPlaceholderValue(`${RUNFREE_PLACEHOLDER_VALUE} `)).toBe(false);
    expect(isPlaceholderValue("")).toBe(false);
    expect(isPlaceholderValue(undefined)).toBe(false);
  });
});
