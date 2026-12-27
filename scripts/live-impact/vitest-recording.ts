// The live Vitest project's half of a recording run (`scripts/live-impact.ts`
// sets the folder). Without the folder nothing here applies.

import fs from "node:fs";
import path from "node:path";


/** A folder holding `functions.json`; the run adds `marks/<live test>`. */
export const LIVE_RECORD_ENV = "RUNFREE_LIVE_RECORD";

export const functionsFile = (folder: string): string => path.join(folder, "functions.json");
export const marksFile = (folder: string, test: string): string => path.join(folder, "marks", test.replaceAll("/", "__"));

/** Marks the product code a live test imports into its own process. */
export function liveMarksPlugin(root: string, folder: string) {
  const numbers = new Map((JSON.parse(fs.readFileSync(functionsFile(folder), "utf8")) as string[]).map((id, number) => [id, number]));
  return {
    name: "live-marks",
    enforce: "pre" as const,
    async transform(_code: string, id: string) {
      // Loaded here, not at the top: every worker loads the Vitest config,
      // and only this process needs the TypeScript compiler.
      const [{ markFunctions }, { isUnitFile }] = await Promise.all([import("./code-units.ts"), import("./inputs.ts")]);
      const file = path.relative(root, id.split("?")[0] as string);
      if (!isUnitFile(file)) return undefined;
      const code = markFunctions(file, fs.readFileSync(path.join(root, file), "utf8"), path.join(import.meta.dirname, "mark.ts"), (unit) => {
        const number = numbers.get(unit);
        if (number === undefined) throw new Error(`no number for ${unit}`);
        return number;
      });
      return { code, map: null };
    },
  };
}
