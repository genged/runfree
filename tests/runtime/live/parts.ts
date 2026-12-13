// A long live file split into parts that run at the same time.
//
// The cases stay in one `*.live-suite.ts` module, written as before. Each
// `<name>-<n>.live.test.ts` file calls the suite with its part number, so each
// part provisions its own runtime and runs only its own cases. The wall clock
// of a run is at least its longest file; parts bring that down to the longest
// part without copying a file's helpers.
//
// The suite lists, by title, the cases of every part after the first. A case
// listed nowhere belongs to the first part, so a new case always runs. A
// listed title that names no case fails its own part before any case runs,
// so a renamed case cannot move to the first part unnoticed.

import type { TestContext } from "vitest";

export type CaseRegistrar = (title: string, body: (context: TestContext) => unknown, timeoutMs?: number) => void;

/** The titles of part 2, part 3, and so on. Part 1 is every other case. */
export type LaterParts = readonly (readonly string[])[];

export type PartSelection = Readonly<{
  /** Wraps a registrar so it registers only this part's cases. */
  only: (register: CaseRegistrar) => CaseRegistrar;
  /** Call once every case is registered (a file-level `beforeAll`): refuses a listed title no case used. */
  done: () => void;
}>;

/** The 0-based part a title belongs to. */
export function partOfTitle(laterParts: LaterParts, title: string): number {
  return laterParts.findIndex((titles) => titles.includes(title)) + 1;
}

/** Selects part `part` (0-based; 0 is the unlisted cases) for the suite named `suite`. */
export function selectPart(laterParts: LaterParts, part: number, suite: string): PartSelection {
  if (!Number.isInteger(part) || part < 0 || part > laterParts.length) {
    throw new Error(`${suite}: part must be 0 to ${laterParts.length}, got ${part}`);
  }
  const listed = laterParts.flat();
  const repeated = listed.filter((title, index) => listed.indexOf(title) !== index);
  if (repeated.length > 0) throw new Error(`${suite}: a case is listed in two parts: ${JSON.stringify(repeated)}`);
  const seen = new Set<string>();
  return {
    only: (register) => (title, body, timeoutMs) => {
      seen.add(title);
      if (partOfTitle(laterParts, title) === part) register(title, body, timeoutMs);
    },
    done: () => {
      // Only this part's own list: a suite may register a describe in one
      // part alone, so another part never sees that describe's titles.
      const stale = (laterParts[part - 1] ?? []).filter((title) => !seen.has(title));
      if (stale.length > 0) throw new Error(`${suite}: part lists name no case: ${JSON.stringify(stale)}`);
    },
  };
}
