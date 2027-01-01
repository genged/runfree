import { describe, expect, test } from "vitest";

import { credentialSelected, heldCredentialSelection, holdCredentialSelection, parseCredentialSelection, selectedTokens } from "./credential-selection.ts";

describe("parseCredentialSelection", () => {
  test("accepts repeated flags and comma-separated lists, sorted and without duplicates", () => {
    expect(parseCredentialSelection([])).toEqual([]);
    expect(parseCredentialSelection(["github,gemini", " stripe ", "github"])).toEqual(["gemini", "github", "stripe"]);
  });

  test.each([[""], ["github,"], [",github"], ["a,,b"], ["GitHub"], ["git hub"], ["*"]])("refuses %j", (value) => {
    expect(() => parseCredentialSelection([value])).toThrow("--credential");
  });

  test("refuses more than the session file may carry", () => {
    const names = Array.from({ length: 33 }, (_, index) => `c${index}`).join(",");
    expect(() => parseCredentialSelection([names])).toThrow("at most 32");
  });
});

describe("the hold", () => {
  test("covers everything until held, then only the selection, and releases once", () => {
    expect(credentialSelected("github")).toBe(true);
    const release = holdCredentialSelection(["github"]);
    try {
      expect(selectedTokens({ gemini: 1, github: 2 })).toEqual({ github: 2 });
      expect(credentialSelected("gemini")).toBe(false);
      expect(() => holdCredentialSelection([])).toThrow("already held");
    } finally {
      release();
      release();
    }
    expect(heldCredentialSelection()).toBeUndefined();
  });
});
