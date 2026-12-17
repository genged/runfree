import path from "node:path";

import { CLAUDE_JSON_SUBPATH } from "./claude-json.ts";
import { AGENT_HOME_TARGETS } from "./runtime/mount-target-policy.ts";

export type AgentStateBootstrap =
  | { type: "empty-directory" }
  | { type: "empty-json-file" }
  | { type: "codex-file-credential-store" };

export type AgentStateMount = {
  bootstrap: AgentStateBootstrap;
  containerPath: string;
  hostSubdir: string;
  id: string;
  kind: "directory" | "file";
  mode: number;
};

export const HEADLESS_OUTPUT_FORMATS = ["claude-stream-json", "codex-exec-json", "pi-json"] as const;
export type HeadlessOutputFormat = (typeof HEADLESS_OUTPUT_FORMATS)[number];

export type BuiltinAgentDescriptor = {
  directLaunch: {
    args: string[];
    path: string;
  };
  defaultCommand: string;
  legacyDefaultCommands?: string[];
  env: Record<string, string>;
  /**
   * Headless-run argv appended to the default command after any host-chosen
   * conversation id (headless-run spec §3.1, plan C10), and the stdout event
   * format its parser reads. An agent without it has no `runfree run`.
   */
  headless?: Readonly<{ args: readonly string[]; outputFormat: HeadlessOutputFormat }>;
  id: string;
  label: string;
  /**
   * The flag that carries a host-chosen conversation id into a fresh launch:
   * the host mints the id once per public launch and this flag carries it as
   * its own argv element. Fresh launch only; never in resume
   * or picker argv.
   */
  launchConversationIdFlag?: "--session-id";
  processNames: string[];
  resume?: {
    exactArgvPrefix?: string[];
    pickerArgv?: string[];
    /**
     * Printed before a resume that falls back to `pickerArgv`, for an agent
     * whose fallback does not let the user choose the conversation.
     */
    pickerWarning?: string;
  };
  requiredServices: string[];
  stateMounts: AgentStateMount[];
};

type AgentProject = {
  paths: {
    stateDir: string;
  };
};

const AGENT_ID_RE = /^[a-z][a-z0-9-]*$/;
const ENV_NAME_RE = /^[A-Z_][A-Z0-9_]*$/;

const DESCRIPTORS: BuiltinAgentDescriptor[] = [
  {
    id: "claude",
    label: "Claude Code",
    directLaunch: {
      path: "/usr/local/bin/claude",
      args: ["--dangerously-skip-permissions", "--add-dir", "/runfree/inbox"],
    },
    defaultCommand: "claude --dangerously-skip-permissions --add-dir /runfree/inbox",
    legacyDefaultCommands: ["claude --dangerously-skip-permissions"],
    env: {
      DISABLE_AUTOUPDATER: "1",
    },
    stateMounts: [
      {
        id: "config-dir",
        hostSubdir: "claude",
        containerPath: AGENT_HOME_TARGETS.claudeDir,
        kind: "directory",
        mode: 0o700,
        bootstrap: { type: "empty-directory" },
      },
      {
        id: "config-json",
        // Alone in its own folder, so the VM can share the folder (claude-json.ts).
        hostSubdir: CLAUDE_JSON_SUBPATH,
        containerPath: AGENT_HOME_TARGETS.claudeJson,
        kind: "file",
        mode: 0o600,
        bootstrap: { type: "empty-json-file" },
      },
    ],
    headless: {
      args: ["-p", "--output-format", "stream-json", "--verbose"],
      outputFormat: "claude-stream-json",
    },
    requiredServices: ["agent-claude"],
    launchConversationIdFlag: "--session-id",
    processNames: ["claude"],
    resume: {
      exactArgvPrefix: [
        "claude",
        "--dangerously-skip-permissions",
        "--add-dir",
        "/runfree/inbox",
        "--resume",
      ],
      pickerArgv: [
        "claude",
        "--dangerously-skip-permissions",
        "--add-dir",
        "/runfree/inbox",
        "--resume",
      ],
    },
  },
  {
    id: "codex",
    label: "Codex CLI",
    directLaunch: {
      path: "/usr/local/bin/codex",
      args: ["-c", "check_for_update_on_startup=false", "--dangerously-bypass-approvals-and-sandbox"],
    },
    defaultCommand: "codex -c check_for_update_on_startup=false --dangerously-bypass-approvals-and-sandbox",
    legacyDefaultCommands: ["codex --dangerously-bypass-approvals-and-sandbox"],
    env: {
      CODEX_HOME: AGENT_HOME_TARGETS.codexHome,
      CODEX_CA_CERTIFICATE: "/etc/proxy-ca/proxy-ca.crt",
    },
    stateMounts: [
      {
        id: "home",
        hostSubdir: "codex",
        containerPath: AGENT_HOME_TARGETS.codexHome,
        kind: "directory",
        mode: 0o700,
        bootstrap: { type: "codex-file-credential-store" },
      },
    ],
    // Top-level flags stay before the `exec` subcommand; `-` reads the prompt
    // from stdin (pinned 0.156.1 `codex exec --help`). No conversation id:
    // Codex has no launch-time id flag.
    headless: {
      args: ["exec", "--json", "-"],
      outputFormat: "codex-exec-json",
    },
    requiredServices: ["agent-codex"],
    processNames: ["codex"],
    resume: {
      // Codex has no launch-time id option, so exact resume reuses the
      // picker argv with the conversation id appended (spec section 2,
      // maintainer decision 8, 2026-10-06): `codex ... resume <uuid>`.
      exactArgvPrefix: [
        "codex",
        "-c",
        "check_for_update_on_startup=false",
        "resume",
        "--dangerously-bypass-approvals-and-sandbox",
      ],
      pickerArgv: [
        "codex",
        "-c",
        "check_for_update_on_startup=false",
        "resume",
        "--dangerously-bypass-approvals-and-sandbox",
      ],
    },
  },
  {
    id: "pi",
    label: "Pi",
    directLaunch: {
      path: "/usr/local/bin/pi",
      args: [],
    },
    defaultCommand: "pi",
    env: {
      PI_CODING_AGENT_DIR: AGENT_HOME_TARGETS.piAgentDir,
      PI_SKIP_VERSION_CHECK: "1",
      PI_TELEMETRY: "0",
    },
    stateMounts: [
      {
        id: "agent-dir",
        hostSubdir: "pi",
        containerPath: AGENT_HOME_TARGETS.piAgentDir,
        kind: "directory",
        mode: 0o700,
        bootstrap: { type: "empty-directory" },
      },
    ],
    // `-p` reads a piped prompt from stdin (pinned 0.87.1 `main.js`).
    headless: {
      args: ["--mode", "json", "-p"],
      outputFormat: "pi-json",
    },
    requiredServices: ["agent-pi"],
    launchConversationIdFlag: "--session-id",
    processNames: ["pi"],
    resume: {
      exactArgvPrefix: ["pi", "--session"],
      pickerArgv: ["pi", "--resume"],
    },
  },
  {
    id: "antigravity",
    label: "Antigravity CLI",
    directLaunch: {
      path: "/usr/local/bin/agy",
      args: ["--dangerously-skip-permissions"],
    },
    defaultCommand: "agy --dangerously-skip-permissions",
    env: {
      AGY_CLI_DISABLE_AUTO_UPDATE: "true",
      // The CLI keeps its Google login in the OS keyring, which a container
      // has none of; this keeps it in a file under the project-scoped
      // ~/.gemini mount instead (verified against 1.5.25 with a real login).
      AGY_CLI_FORCE_FILE_TOKEN_STORAGE: "1",
    },
    stateMounts: [
      {
        id: "gemini-dir",
        hostSubdir: "antigravity-gemini",
        containerPath: AGENT_HOME_TARGETS.antigravityGeminiDir,
        kind: "directory",
        mode: 0o700,
        bootstrap: { type: "empty-directory" },
      },
      {
        id: "config-dir",
        hostSubdir: "antigravity-config",
        containerPath: AGENT_HOME_TARGETS.antigravityConfigDir,
        kind: "directory",
        mode: 0o700,
        bootstrap: { type: "empty-directory" },
      },
    ],
    // No headless argv yet: the agent-tool contract gate needs a stub model
    // endpoint, and a Google-account login has none, so `runfree run` stays
    // unavailable for this agent until that gate exists.
    requiredServices: ["agent-antigravity"],
    processNames: ["agy", "antigravity"],
    resume: {
      // No launch-time id flag, so the host never learns a conversation id
      // and has no exact resume. Resume continues the workspace's latest
      // conversation; `/resume` in the TUI picks another.
      pickerArgv: ["agy", "--dangerously-skip-permissions", "--continue"],
      pickerWarning: "Antigravity CLI resume continues the latest conversation in this workspace, which may not be the interrupted one; use /resume inside agy to pick another",
    },
  },
];

function assertIdentifier(value: string, label: string): void {
  if (!AGENT_ID_RE.test(value)) {
    throw new Error(`invalid built-in agent ${label}: ${value || "<empty>"}`);
  }
}

function assertRelativeStatePath(value: string, label: string): void {
  if (value.trim() === "" || path.isAbsolute(value)) {
    throw new Error(`${label}.hostSubdir must be relative`);
  }
  const normalized = path.normalize(value);
  if (normalized === ".." || normalized.startsWith(`..${path.sep}`)) {
    throw new Error(`${label}.hostSubdir must stay under the project state directory`);
  }
}

function assertContainerPath(value: string, label: string): void {
  const relative = path.posix.relative("/home/agent", value);
  if (!value.startsWith("/") || relative === "" || relative.startsWith("..") || path.posix.isAbsolute(relative)) {
    throw new Error(`${label}.containerPath must be under /home/agent`);
  }
}

function assertAgentEnv(name: string, value: string, label: string): void {
  if (!ENV_NAME_RE.test(name)) {
    throw new Error(`${label}.${name || "<empty>"} is not a valid environment name`);
  }
  if (name.startsWith("RUNFREE_")) {
    throw new Error(`${label}.${name} uses reserved RUNFREE_ env`);
  }
  if (/[\r\n]/.test(value)) {
    throw new Error(`${label}.${name} must not contain newlines`);
  }
  if (value.startsWith("/") && !(value.startsWith("/home/agent/") || value.startsWith("/etc/proxy-ca/"))) {
    throw new Error(`${label}.${name} must reference an approved container path`);
  }
}

function toEnvPart(value: string): string {
  return value.toUpperCase().replace(/[^A-Z0-9]+/g, "_").replace(/^_+|_+$/g, "");
}

export function agentStateEnvName(agentId: string, mountId: string): string {
  return `RUNFREE_AGENT_STATE_${toEnvPart(agentId)}_${toEnvPart(mountId)}`;
}

export function validateBuiltinAgentDescriptors(descriptors: readonly BuiltinAgentDescriptor[]): void {
  const ids = new Set<string>();
  const stateEnvNames = new Set<string>();
  for (const descriptor of descriptors) {
    assertIdentifier(descriptor.id, "id");
    if (ids.has(descriptor.id)) throw new Error(`duplicate built-in agent id: ${descriptor.id}`);
    ids.add(descriptor.id);
    if (descriptor.label.trim() === "") throw new Error(`built-in agent ${descriptor.id} label must be non-empty`);
    if (descriptor.defaultCommand.trim() === "") throw new Error(`built-in agent ${descriptor.id} command must be non-empty`);
    if (!descriptor.directLaunch.path.startsWith("/usr/local/bin/")
      || path.posix.normalize(descriptor.directLaunch.path) !== descriptor.directLaunch.path
      || descriptor.directLaunch.path.endsWith("/")
      || descriptor.directLaunch.args.some((entry) => entry === "" || /[\r\n\0]/.test(entry))) {
      throw new Error(`built-in agent ${descriptor.id} direct launch must use bounded canonical argv`);
    }
    const directLaunchCommand = [path.posix.basename(descriptor.directLaunch.path), ...descriptor.directLaunch.args].join(" ");
    if (directLaunchCommand !== descriptor.defaultCommand) {
      throw new Error(`built-in agent ${descriptor.id} direct launch must match its default command`);
    }
    if (descriptor.launchConversationIdFlag !== undefined && descriptor.launchConversationIdFlag !== "--session-id") {
      throw new Error(`built-in agent ${descriptor.id} launch conversation id flag must be --session-id`);
    }
    if (descriptor.headless !== undefined) {
      const { args, outputFormat } = descriptor.headless;
      // Control characters (C0 and DEL) never belong in host-minted argv.
      if (args.length === 0 || args.some((entry) => entry === "" || /[\u0000-\u001f\u007f]/.test(entry))) {
        throw new Error(`built-in agent ${descriptor.id} headless argv must contain safe non-empty elements`);
      }
      if (args.includes("--session-id")) {
        throw new Error(`built-in agent ${descriptor.id} headless argv must not carry --session-id`);
      }
      if (!HEADLESS_OUTPUT_FORMATS.includes(outputFormat)) {
        throw new Error(`built-in agent ${descriptor.id} headless output format is not known`);
      }
    }
    for (const command of descriptor.legacyDefaultCommands ?? []) {
      if (command.trim() === "" || command === descriptor.defaultCommand) {
        throw new Error(`built-in agent ${descriptor.id} legacy command must be non-empty and distinct`);
      }
    }
    for (const [name, value] of Object.entries(descriptor.env)) {
      assertAgentEnv(name, value, `built-in agent ${descriptor.id} env`);
    }
    for (const processName of descriptor.processNames) {
      if (processName.trim() === "" || /[\s/]/.test(processName)) {
        throw new Error(`built-in agent ${descriptor.id} process names must be simple names`);
      }
    }
    for (const serviceId of descriptor.requiredServices) {
      assertIdentifier(serviceId, `required service for ${descriptor.id}`);
    }
    for (const argv of [descriptor.resume?.exactArgvPrefix, descriptor.resume?.pickerArgv]) {
      if (argv === undefined) continue;
      if (argv.length === 0 || argv.some((entry) => entry.trim() === "" || /[\r\n\0]/.test(entry))) {
        throw new Error(`built-in agent ${descriptor.id} resume argv must contain safe non-empty elements`);
      }
      if (argv.includes("--session-id")) {
        throw new Error(`built-in agent ${descriptor.id} resume argv must not carry --session-id`);
      }
    }
    const pickerWarning = descriptor.resume?.pickerWarning;
    if (pickerWarning !== undefined
      && (pickerWarning.trim() === "" || /[\u0000-\u001f\u007f]/.test(pickerWarning) || !descriptor.resume?.pickerArgv)) {
      throw new Error(`built-in agent ${descriptor.id} resume picker warning must be one non-empty line next to a picker argv`);
    }
    for (const mount of descriptor.stateMounts) {
      const label = `built-in agent ${descriptor.id} state mount ${mount.id}`;
      assertIdentifier(mount.id, "state mount id");
      assertRelativeStatePath(mount.hostSubdir, label);
      assertContainerPath(mount.containerPath, label);
      if (!Number.isInteger(mount.mode) || mount.mode < 0 || mount.mode > 0o777) {
        throw new Error(`${label}.mode must be a file mode`);
      }
      if (mount.kind === "file" && mount.bootstrap.type === "empty-directory") {
        throw new Error(`${label} cannot use directory bootstrap for a file`);
      }
      const stateEnvName = agentStateEnvName(descriptor.id, mount.id);
      if (stateEnvNames.has(stateEnvName)) throw new Error(`duplicate agent state env: ${stateEnvName}`);
      stateEnvNames.add(stateEnvName);
    }
  }
}

validateBuiltinAgentDescriptors(DESCRIPTORS);

export const BUILTIN_AGENT_DESCRIPTORS: readonly BuiltinAgentDescriptor[] = DESCRIPTORS;
export const MCP_AGENT_IDS = ["claude", "codex"] as const;

export function builtinAgent(id: string): BuiltinAgentDescriptor | undefined {
  return BUILTIN_AGENT_DESCRIPTORS.find((descriptor) => descriptor.id === id);
}

export function agentChoiceLabel(id: string): string {
  const descriptor = builtinAgent(id);
  return descriptor ? `${descriptor.label} (${descriptor.id})` : id;
}

export function isMcpAgentId(value: string | undefined): value is (typeof MCP_AGENT_IDS)[number] {
  return value !== undefined && MCP_AGENT_IDS.some((id) => id === value);
}

export function defaultBuiltinAgentCommands(): Record<string, { command: string }> {
  return Object.fromEntries(BUILTIN_AGENT_DESCRIPTORS.map((descriptor) => [
    descriptor.id,
    { command: descriptor.defaultCommand },
  ]));
}

export function agentStateHostPath(project: AgentProject, mount: AgentStateMount): string {
  return path.join(project.paths.stateDir, mount.hostSubdir);
}

export function agentStateEnvironment(project: AgentProject): Record<string, string> {
  return Object.fromEntries(BUILTIN_AGENT_DESCRIPTORS.flatMap((descriptor) => descriptor.stateMounts.map((mount) => [
    agentStateEnvName(descriptor.id, mount.id),
    agentStateHostPath(project, mount),
  ])));
}

export function composeAgentStateMounts(): Array<{ sourceEnv: string; target: string; readOnly?: boolean }> {
  return BUILTIN_AGENT_DESCRIPTORS.flatMap((descriptor) => descriptor.stateMounts.map((mount) => ({
    sourceEnv: agentStateEnvName(descriptor.id, mount.id),
    target: mount.containerPath,
  })));
}

export function composeAgentEnvironment(): Record<string, string> {
  return Object.assign({}, ...BUILTIN_AGENT_DESCRIPTORS.map((descriptor) => descriptor.env)) as Record<string, string>;
}

function sortedRecord(record: Record<string, string>): Record<string, string> {
  return Object.fromEntries(Object.entries(record).sort(([left], [right]) => left.localeCompare(right)));
}

export function agentDescriptorRuntimeInputs(): object[] {
  return BUILTIN_AGENT_DESCRIPTORS.map((descriptor) => ({
    defaultCommand: descriptor.defaultCommand,
    legacyDefaultCommands: descriptor.legacyDefaultCommands,
    env: sortedRecord(descriptor.env),
    id: descriptor.id,
    label: descriptor.label,
    ...(descriptor.launchConversationIdFlag ? { launchConversationIdFlag: descriptor.launchConversationIdFlag } : {}),
    processNames: [...descriptor.processNames].sort(),
    ...(descriptor.resume ? { resume: descriptor.resume } : {}),
    requiredServices: [...descriptor.requiredServices].sort(),
    stateMounts: descriptor.stateMounts.map((mount) => ({
      bootstrap: mount.bootstrap,
      containerPath: mount.containerPath,
      hostSubdir: mount.hostSubdir,
      id: mount.id,
      kind: mount.kind,
      mode: mount.mode,
    })),
  }));
}
