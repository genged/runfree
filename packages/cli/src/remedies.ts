// The remedy registry (output contract D4).
//
// Every `runfree ...` command the host CLI prints as a next step is rendered
// here, never hand-written at the emitting site. `scripts/emitted-commands.test.ts`
// parses each registry rendering under the real yargs app, so a remedy that
// names a command or flag that does not exist fails the gate instead of
// reaching an operator.
//
// Decision 2 (settled 2026-09-02): rebuild hints use the interactive form.
// `--yes` appears only where the surrounding workflow already selected
// unattended operation; a non-TTY alone is not consent to a destructive
// default, so `rebuildUnattended` is reserved for those callers.

import { hostRulesCommand, type RequestPolicyJson } from "@runfree/runtime-contracts/network-policy";

export const remedy = {
  up: (): string => "runfree up",
  stop: (): string => "runfree stop",
  rebuild: (): string => "runfree rebuild",
  rebuildUnattended: (): string => "runfree rebuild --yes",
  destroyForce: (): string => "runfree destroy --force",
  doctor: (): string => "runfree doctor",
  sessions: (): string => "runfree sessions",
  sessionsAll: (): string => "runfree sessions --all",
  sessionsStop: (sessionId: string): string => `runfree sessions stop ${sessionId}`,
  approvals: (): string => "runfree approvals",
  approvalsWatch: (): string => "runfree approvals --watch",
  policyStatus: (): string => "runfree policy status",
  policyReview: (layer: "project" | "local"): string => `runfree policy review --${layer}`,
  policyApprove: (layer: "project" | "local"): string => `runfree policy approve --${layer}`,
  policyUseApproved: (): string => "runfree policy use-approved",
  hostAdd: (host: string, options: { local?: boolean } = {}): string => `runfree host add ${host}${options.local ? " --local" : ""}`,
  hostExplain: (host: string): string => `runfree host explain ${host}`,
  hostRules: (host: string): string => `runfree host rules ${host}`,
  hostRulesClear: (host: string, options: { local?: boolean; service?: string } = {}): string =>
    `runfree host rules ${host} --clear${options.service ? ` --service ${options.service}` : ""}${options.local ? " --local" : ""}`,
  // A set repeated with the flags the operator gave (`delta`, the fields
  // those flags set), the owning service, and the layer that holds it.
  hostRulesSet: (host: string, delta: RequestPolicyJson, options: { local?: boolean; service?: string } = {}): string => [
    hostRulesCommand(host, delta).command,
    ...(options.service ? [`--service ${options.service}`] : []),
    ...(options.local ? ["--local"] : []),
  ].join(" "),
  serviceEnable: (id: string): string => `runfree service enable ${id}`,
  serviceDisable: (id: string, options: { local?: boolean } = {}): string => `runfree service disable ${id}${options.local ? " --local" : ""}`,
  // A re-run of `service enable` rebuilds the selection from its own flags,
  // so the rendering repeats the hosts already skipped and the write mode.
  serviceEnableSkipHost: (
    id: string,
    host: string,
    options: { alreadySkipped?: readonly string[]; local?: boolean; writeMode?: "allow-write" | "read-only" } = {},
  ): string => [
    `runfree service enable ${id}`,
    ...Array.from(new Set([...(options.alreadySkipped ?? []), host])).sort().map((skipped) => `--skip-host ${skipped}`),
    ...(options.writeMode === "read-only" ? ["--read-only"] : options.writeMode === "allow-write" ? ["--allow-write"] : []),
    ...(options.local ? ["--local"] : []),
  ].join(" "),
  // `sourceArgs` repeats the credential-source flags the operator already gave
  // ("--from-source src"), so the rendered command is the one they ran plus
  // the missing parameter.
  serviceEnableParam: (id: string, key: string, options: { sourceArgs?: string } = {}): string =>
    `runfree service enable ${id}${options.sourceArgs ? ` ${options.sourceArgs}` : ""} --param ${key}=<value>`,
  // A re-run of the operator's `service enable`: the source flags they gave,
  // the hosts already skipped, the write mode, and the layer.
  serviceEnableRetry: (
    id: string,
    options: { local?: boolean; skippedHosts?: readonly string[]; sourceArgs?: string; writeMode?: "allow-write" | "read-only" } = {},
  ): string => [
    `runfree service enable ${id}`,
    ...[...(options.skippedHosts ?? [])].sort().map((skipped) => `--skip-host ${skipped}`),
    ...(options.writeMode === "read-only" ? ["--read-only"] : options.writeMode === "allow-write" ? ["--allow-write"] : []),
    ...(options.sourceArgs ? [options.sourceArgs] : []),
    ...(options.local ? ["--local"] : []),
  ].join(" "),
  serviceEnableFromItem: (id: string): string => `runfree service enable ${id} --from-1password-item op://<vault>/<item>`,
  serviceEnableHelp: (): string => "runfree service enable --help",
  serviceExplain: (id: string): string => `runfree service explain ${id}`,
  // `--source project` keeps the command exact when a user or local entry
  // shares the server name.
  mcpEnableProject: (agent: string, server: string): string => `runfree mcp enable ${agent} ${server} --source project`,
  mcpEnable: (agent: string, server: string, source?: string): string => `runfree mcp enable ${agent} ${server}${source ? ` --source ${source}` : ""}`,
  // R20: the static-token reclaim path for a project server whose OAuth
  // endpoint is on a well-known host.
  mcpEnableProjectFromEnv: (agent: string, server: string, env: string): string =>
    `runfree mcp enable ${agent} ${server} --source project --from-env ${env}`,
  mcpRevoke: (agent: string, server: string): string => `runfree mcp revoke ${agent} ${server}`,
  credentialSetSourceFromEnv: (name: string, env: string): string => `runfree credential set-source ${name} --from-env ${env}`,
  credentialAdd: (name: string, host: string, source: string): string =>
    `runfree credential add ${name} --host ${host} --from-source ${source}`,
  credentialRemove: (name: string): string => `runfree credential remove ${name}`,
  credentialUnlink: (name: string, host: string): string => `runfree credential unlink ${name} --host ${host}`,
  credentialSourceOnePassword: (name: string): string => `runfree credential source 1password ${name}`,
  credentialSourceLogin: (name: string): string => `runfree credential source login ${name}`,
  credentialSourceRemove: (name: string): string => `runfree credential source remove ${name}`,
  // The never-ask rule for runs: each fix rebinds through a connection, or
  // to an env source.
  credentialSetSourceOnePasswordVia: (name: string, ref: string, via: string): string =>
    `runfree credential set-source ${name} --from-1password ${ref} --via ${via} --replace-source`,
  credentialSetSourceNamedVia: (name: string, source: string, via: string): string =>
    `runfree credential set-source ${name} --from-source ${source} --via ${via} --replace-source`,
  credentialSetSourceFromEnvReplace: (name: string, env: string): string =>
    `runfree credential set-source ${name} --from-env ${env} --replace-source`,
  serviceEnableOnePasswordVia: (id: string, ref: string, via: string): string =>
    `runfree service enable ${id} --from-1password ${ref} --via ${via} --replace-source`,
  serviceEnableNamedVia: (id: string, source: string, via: string): string =>
    `runfree service enable ${id} --from-source ${source} --via ${via} --replace-source`,
  serviceEnableFromEnvReplace: (id: string, env: string): string => `runfree service enable ${id} --from-env ${env} --replace-source`,
  mcpEnableProjectFromEnvReplace: (agent: string, server: string, env: string): string =>
    `runfree mcp enable ${agent} ${server} --source project --from-env ${env} --replace-source`,
  imageApproveContext: (): string => "runfree image approve-context",
  imageInit: (): string => "runfree image init",
  destroy: (): string => "runfree destroy",
  runtimeReloadPolicy: (): string => "runfree runtime reload-policy",
  forwardStatus: (): string => "runfree forward status",
  forwardStop: (): string => "runfree forward stop",
  status: (): string => "runfree status",
  statusVerbose: (): string => "runfree status --verbose",
  help: (): string => "runfree help",
  init: (): string => "runfree init",
  hostServiceAdd: (name: string, port: number | string): string => `runfree host-service add ${name} --port ${port}`,
  hostServiceRemove: (name: string): string => `runfree host-service remove ${name}`,
  hostServiceList: (): string => "runfree host-service list",
  hostServiceRepair: (): string => "runfree host-service list --repair",
} as const;

// One sample rendering per registry entry, for the parse gate.
export function sampleRemedyRenderings(): string[] {
  return [
    remedy.up(),
    remedy.stop(),
    remedy.rebuild(),
    remedy.rebuildUnattended(),
    remedy.destroyForce(),
    remedy.doctor(),
    remedy.sessions(),
    remedy.sessionsAll(),
    remedy.sessionsStop("rf-20260801-c0de01"),
    remedy.approvals(),
    remedy.approvalsWatch(),
    remedy.policyStatus(),
    remedy.policyReview("project"),
    remedy.policyReview("local"),
    remedy.policyApprove("project"),
    remedy.policyUseApproved(),
    remedy.hostAdd("api.example.com"),
    remedy.hostAdd("api.example.com", { local: true }),
    remedy.hostExplain("api.example.com"),
    remedy.hostRules("api.example.com"),
    remedy.hostRulesClear("api.example.com"),
    remedy.hostRulesClear("api.example.com", { local: true }),
    remedy.hostRulesClear("api.example.com", { local: true, service: "github" }),
    remedy.hostRulesSet("api.example.com", { gitPush: "deny" }, { service: "github" }),
    remedy.hostRulesSet("api.example.com", {
      methods: ["GET", "POST"],
      pathPrefixes: ["/api/"],
      gitPush: "deny",
      writeAction: "ask",
    }, { local: true, service: "github" }),
    remedy.hostRulesSet("api.example.com", { writeAction: "deny" }),
    remedy.serviceEnable("github"),
    remedy.serviceDisable("github"),
    remedy.serviceDisable("github", { local: true }),
    remedy.serviceEnableSkipHost("github", "avatars.githubusercontent.com"),
    remedy.serviceEnableSkipHost("github", "avatars.githubusercontent.com", {
      alreadySkipped: ["codeload.github.com"],
      local: true,
      writeMode: "read-only",
    }),
    remedy.serviceEnableSkipHost("github", "avatars.githubusercontent.com", { writeMode: "allow-write" }),
    remedy.serviceEnableParam("apple-ads", "client-id"),
    remedy.serviceEnableParam("apple-ads", "client-id", { sourceArgs: "--from-source src" }),
    remedy.serviceEnableRetry("github"),
    remedy.serviceEnableRetry("github", {
      local: true,
      skippedHosts: ["objects.githubusercontent.com"],
      sourceArgs: "--from-source github-cli",
      writeMode: "read-only",
    }),
    remedy.serviceEnableFromItem("apple-ads"),
    remedy.serviceEnableHelp(),
    remedy.serviceExplain("github"),
    remedy.mcpEnableProject("claude", "srv"),
    remedy.mcpEnableProject("claude", "<server>"),
    remedy.mcpEnable("codex", "srv", "user"),
    remedy.mcpEnable("<agent>", "<server>"),
    remedy.mcpEnableProjectFromEnv("claude", "github", "GITHUB_MCP_TOKEN"),
    remedy.mcpRevoke("claude", "srv"),
    remedy.credentialSetSourceFromEnv("mcp-claude-github-auth", "GITHUB_MCP_TOKEN"),
    remedy.credentialAdd("github", "api.github.com", "github-cli"),
    remedy.credentialRemove("github"),
    remedy.credentialUnlink("github", "api.github.com"),
    remedy.credentialSourceOnePassword("automation"),
    remedy.credentialSourceLogin("automation"),
    remedy.credentialSourceRemove("automation"),
    remedy.credentialSourceOnePassword("<connection>"),
    remedy.credentialSetSourceOnePasswordVia("github", "op://Automation/github/token", "automation"),
    remedy.credentialSetSourceOnePasswordVia("github", "op://<vault>/<item>/<field>", "<connection>"),
    remedy.credentialSetSourceNamedVia("appstore", "appstore-jwt", "automation"),
    remedy.credentialSetSourceNamedVia("appstore", "appstore-jwt", "<connection>"),
    remedy.credentialSetSourceFromEnvReplace("github", "<ENV_VAR>"),
    remedy.serviceEnableOnePasswordVia("github", "op://<vault>/<item>/<field>", "automation"),
    remedy.serviceEnableNamedVia("apple-ads", "apple-ads-jwt", "<connection>"),
    remedy.serviceEnableFromEnvReplace("github", "<ENV_VAR>"),
    remedy.mcpEnableProjectFromEnvReplace("claude", "github", "<ENV_VAR>"),
    remedy.imageApproveContext(),
    remedy.imageInit(),
    remedy.destroy(),
    remedy.runtimeReloadPolicy(),
    remedy.forwardStatus(),
    remedy.forwardStop(),
    remedy.status(),
    remedy.statusVerbose(),
    remedy.help(),
    remedy.init(),
    remedy.hostServiceAdd("devserver", 3000),
    remedy.hostServiceRemove("devserver"),
    remedy.hostServiceList(),
    remedy.hostServiceRepair(),
  ];
}
