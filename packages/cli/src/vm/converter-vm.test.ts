import { describe, expect, test } from "vitest";

import { converterFolderName, guestText, isConverterFolderName } from "./converter-vm.ts";

describe("converter folder name", () => {
  test("c-<6 hex>, no other shape", () => {
    expect(converterFolderName("0a1b2c")).toBe("c-0a1b2c");
    for (const bad of ["", "0A1B2C", "0a1b2", "0a1b2c3", "../x", "0a1b2g"]) expect(() => converterFolderName(bad)).toThrow(/bad converter id/);
    expect(isConverterFolderName("c-0a1b2c")).toBe(true);
    for (const other of ["s-1-0a1b2c", "proxy", "c-0a1b2c/x", "c-0A1B2C"]) expect(isConverterFolderName(other)).toBe(false);
  });
});

describe("guest text in error messages", () => {
  test("printable ASCII only, capped", () => {
    expect(guestText(Buffer.from("tar: bad\u001b[31m\u0000name\r\n"))).toBe("tar: bad?[31m?name?");
    const long = guestText("x".repeat(5000));
    expect(long.length).toBe(2048 + 3);
    expect(long.endsWith("...")).toBe(true);
  });
});
