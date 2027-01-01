// `runfree doctor` and `runfree runtime reload-policy` — operational,
// parser-light admin commands. doctor is read-only (diagnose blocked hosts);
// runtime reload-policy reloads policy and syncs tokens. Both run within the
// admin state; the parser validates before either touches the proxy.

import type { ArgumentsCamelCase } from "yargs";

import { createAdminState } from "../../admin/context.ts";
import { doctorIntent, doctorJsonIntent, runAdminAction } from "../../admin/options.ts";
import { withJsonFailure } from "../../json-output.ts";
import type { RunfreeCommandContext } from "../context.ts";
import { withExamples } from "../examples.ts";
import type { CommandHandlerFactory, CommandModule } from "../types.ts";
import { nodeRuntimeIO } from "../../runtime.ts";
import { runtimeBackend } from "../../runtime/backend.ts";

type DoctorArgs = { json?: boolean; "post-failure"?: boolean; tail?: string };

function adminRun(context: RunfreeCommandContext, action: () => Promise<void> | void): Promise<number> {
  return runAdminAction(createAdminState(context.adminContext()), action);
}

export const doctorCommand: CommandModule = {
  name: "doctor",
  register: (parser, context: RunfreeCommandContext, handler: CommandHandlerFactory) =>
    parser.command(
      "doctor",
      "Diagnose blocked proxy hosts",
      (cmd) =>
        withExamples(
          cmd
            .option("post-failure", { type: "boolean", describe: "Quiet output for end-of-session hooks" })
            .option("tail", { type: "string", requiresArg: true, describe: "Proxy log lines to scan" })
            .option("json", { type: "boolean", describe: "Print every refusal in the scanned lines as JSON" })
            .conflicts("json", "post-failure"),
          "doctor",
        ).epilogue(
          "Reads recent proxy denial events and suggests exact 'runfree host add/rules' commands. This command only reads; it never changes policy.",
        ),
      handler((argv: ArgumentsCamelCase<DoctorArgs>) =>
        argv.json
          // Twice: the admin state can fail to build, and it also turns an
          // admin refusal inside it into an exit status.
          ? withJsonFailure(true, () => adminRun(context, () => withJsonFailure(true, () => doctorJsonIntent({ tail: argv.tail }))))
          : adminRun(context, () => doctorIntent({ postFailure: Boolean(argv["post-failure"]), tail: argv.tail })),
      ),
    ),
};

export const runtimeAdminCommand: CommandModule = {
  name: "runtime",
  group: true,
  register: (parser, context: RunfreeCommandContext, handler: CommandHandlerFactory) =>
    parser.command(
      "runtime",
      "Runtime maintenance",
      (runtime) => {
        const built = runtime.command(
          "reload-policy",
          "Reload runtime policy and sync credentials",
          (cmd) => cmd.option("force", { type: "boolean", default: false, describe: "Authorize proxy restart while sessions are live" })
            .epilogue("Restart the proxy, reload policy, and re-sync proxy-managed tokens. Live sessions require --force."),
          handler((argv: ArgumentsCamelCase<{ force: boolean }>) => adminRun(context, () => runtimeBackend().restart({ force: argv.force }, () => context.runtimeContext()))),
        );
        built.command("recover", "Resume the pending compatible proxy replacement",
          (cmd) => cmd.option("retry", { type: "boolean", default: false, describe: "Grant this transaction a new 120-second, two-creation allowance" }),
          handler(async (argv: ArgumentsCamelCase<{ retry: boolean }>) =>
            runtimeBackend().recover(context.runtimeContext(), nodeRuntimeIO, { retry: argv.retry })));
        // Hidden: the VM runtime's project daemon and its sync one-shot (VM
        // runtime plan WP2.3, D-2, D-3). Started by runfree itself, never by
        // users; not in help.
        built.command("projectd", false,
          (cmd) => cmd.option("project", { type: "string", demandOption: true }).option("idle-seconds", { type: "number" }).strict(),
          handler(async (argv: ArgumentsCamelCase<{ project: string; "idle-seconds"?: number }>) =>
            (await import("../../vm/projectd/command.ts")).runProjectdCommand({ project: argv.project, idleSeconds: argv["idle-seconds"] })));
        built.command("projectd-call", false,
          (cmd) => cmd.option("project", { type: "string", demandOption: true }).strict(),
          handler(async (argv: ArgumentsCamelCase<{ project: string }>) =>
            (await import("../../vm/projectd/command.ts")).runProjectdCallCommand({ project: argv.project })));
        // Hidden: the VM runtime's dialer (D28, plan WP2.5). projectd starts
        // it under `rfconfine run --net host`; its control comes over stdin.
        built.command("dialer", false,
          (cmd) => cmd.option("socket", { type: "string", demandOption: true }).option("dns-server", { type: "string", array: true, default: [] }).strict(),
          handler(async (argv: ArgumentsCamelCase<{ socket: string; "dns-server": string[] }>) => {
            const { dialerArgs, dialerProcessMain } = await import("../../vm/projectd/dialer-process.ts");
            return dialerProcessMain(dialerArgs(argv.socket, argv["dns-server"]));
          }));
        return withExamples(built, "runtime").demandCommand(1);
      },
      () => {},
    ),
};
