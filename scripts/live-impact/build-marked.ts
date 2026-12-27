// Runs under Bun: `bun build-marked.ts <functions.json> <entry>=<outfile>...`.
// Builds the programs the live suite starts, with every function marked. They
// are the shipped CLI in all else: the same bundler, runtime, and sources.

import fs from "node:fs";
import path from "node:path";

import { markFunctions } from "./code-units.ts";
import { isUnitFile } from "./inputs.ts";

type Loaded = { contents: string; loader: "js" };
type Build = { onLoad(filter: { filter: RegExp }, load: (file: { path: string }) => Loaded | undefined): void };
declare const Bun: { build(options: object): Promise<{ success: boolean; logs: readonly unknown[] }> };

const root = path.resolve(import.meta.dirname, "../..");
const markModule = path.join(import.meta.dirname, "mark.ts");
const [functionsFile, ...builds] = process.argv.slice(2);
const numbers = new Map((JSON.parse(fs.readFileSync(functionsFile as string, "utf8")) as string[]).map((id, number) => [id, number]));

const plugin = {
  name: "live-marks",
  setup(build: Build): void {
    build.onLoad({ filter: /\.ts$/u }, (file) => {
      const relative = path.relative(root, file.path);
      if (!isUnitFile(relative)) return undefined;
      return { contents: markFunctions(relative, fs.readFileSync(file.path, "utf8"), markModule, (id) => numberOf(id)), loader: "js" };
    });
  },
};

function numberOf(id: string): number {
  const number = numbers.get(id);
  if (number === undefined) throw new Error(`no number for ${id}`);
  return number;
}

for (const build of builds) {
  const [entry, outfile] = build.split("=") as [string, string];
  fs.mkdirSync(path.dirname(outfile), { recursive: true });
  const compiled = !outfile.endsWith(".mjs");
  const result = await Bun.build({
    entrypoints: [entry],
    plugins: [plugin],
    ...(compiled
      ? { target: "bun", compile: { outfile } }
      : { target: "node", outdir: path.dirname(outfile), naming: path.basename(outfile) }),
  });
  if (!result.success) {
    console.error(...result.logs);
    process.exit(1);
  }
}
