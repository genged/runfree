import { afterEach, describe, expect, test, vi } from "vitest";

import { createMcpLoginOutput, runMcpLogin } from "./mcp-login.ts";

const REDIRECT = encodeURIComponent("http://127.0.0.1:47101/callback/x");
const SIGN_IN = `https://auth.example.com/authorize?response_type=code&redirect_uri=${REDIRECT}&state=s`;
const ENTRY = { agent: "codex", name: "posthog" } as const;

function urls(...chunks: (string | Buffer)[]): string[] {
  const found: string[] = [];
  const output = createMcpLoginOutput((url) => found.push(url.href));
  for (const chunk of chunks) output.push(Buffer.from(chunk as string));
  return found;
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

describe("createMcpLoginOutput", () => {
  test("finds the URL in the output of the pinned agents", () => {
    expect(urls(`Authorize \`x\` by opening this URL in your browser:\n${SIGN_IN}\n\n`)).toEqual([SIGN_IN]);
    // Claude prints a terminal hyperlink: the target, then the colored text.
    expect(urls(`visit:\r\n  \x1b]8;;${SIGN_IN}\x07\x1b[94m${SIGN_IN}\x1b[39m\x1b]8;;\x07\r\n`)).toEqual([SIGN_IN]);
    const localhost = SIGN_IN.replace("127.0.0.1", "localhost");
    expect(urls(`${localhost}\n`)).toEqual([localhost]);
  });

  test("never reports a URL that a chunk boundary cut short", () => {
    expect(urls(SIGN_IN)).toEqual([]);
    expect(urls(SIGN_IN.slice(0, -4), SIGN_IN.slice(-4), "\n")).toEqual([SIGN_IN]);
    expect(urls(...`${SIGN_IN}\n`.split(""))).toEqual([SIGN_IN]);
  });

  test("reports only the first sign-in URL, and skips other links before it", () => {
    expect(urls(`see https://docs.example.com/login\n${SIGN_IN}\n${SIGN_IN.replace("auth.", "evil.")}\n`)).toEqual([SIGN_IN]);
  });

  test.each([
    ["plain HTTP", SIGN_IN.replace("https:", "http:")],
    ["another scheme", SIGN_IN.replace("https:", "javascript:")],
    ["userinfo", SIGN_IN.replace("https://", "https://auth.example.com@evil.example/")
      .replace("evil.example/auth.example.com", "evil.example")],
    ["no callback", "https://auth.example.com/authorize?state=s"],
    ["a callback that is not on this computer", SIGN_IN.replace("127.0.0.1", "evil.example")],
    ["a loopback look-alike", SIGN_IN.replace("127.0.0.1", "127.0.0.1.evil.example")],
    ["two callbacks", `${SIGN_IN}&redirect_uri=https%3A%2F%2Fevil.example`],
    ["an overlong URL", `${SIGN_IN}&x=${"a".repeat(9_000)}`],
  ])("refuses %s", (_name, url) => {
    expect(urls(`${url}\n`)).toEqual([]);
  });

  test("still finds the URL after a flood, and keeps a bounded tail", () => {
    const found: string[] = [];
    const output = createMcpLoginOutput((url) => found.push(url.href));
    for (let i = 0; i < 200; i += 1) output.push(Buffer.alloc(64 * 1024, 0x61));
    output.push(Buffer.from(`\n${SIGN_IN}\n`));
    expect(found).toEqual([SIGN_IN]);
    output.push(Buffer.from(Array.from({ length: 50 }, (_, i) => `line ${i}`).join("\n")));
    expect(output.tail()).toEqual(Array.from({ length: 8 }, (_, i) => `line ${42 + i}`));
  });

  test("the tail carries no control, bidi or escape bytes", () => {
    const output = createMcpLoginOutput(() => undefined);
    output.push(Buffer.from("\x1b[2J\x1b]0;title\x07error: \u202egnp\x08\x1bc\n"));
    expect(output.tail()).toEqual(["error: \\u{202e}gnp\\u{8}\\u{1b}c"]);
  });
});

describe("runMcpLogin", () => {
  function capture() {
    const out: string[] = [];
    const err: string[] = [];
    vi.spyOn(console, "log").mockImplementation((line: string) => { out.push(line); });
    vi.spyOn(console, "error").mockImplementation((line: string) => { err.push(line); });
    return { out, err };
  }

  test("names the sign-in host, prints the URL on its own line, and succeeds", async () => {
    const { out } = capture();
    const status = await runMcpLogin(ENTRY, async ({ onOutput }) => {
      onOutput(Buffer.from(`${SIGN_IN}\n`));
      return { status: 0, interrupted: false };
    });
    expect(status).toBe(0);
    expect(out[0]?.split("\n").slice(0, 3)).toEqual(["Sign in to posthog at auth.example.com:", "", SIGN_IN]);
    expect(out[1]).toContain("Login finished");
  });

  test("a login that exits 0 without a sign-in link is not a success", async () => {
    const { out, err } = capture();
    await expect(runMcpLogin(ENTRY, async () => ({ status: 0, interrupted: false }))).resolves.toBe(1);
    expect(out).toEqual([]);
    expect(err.join("\n")).toContain("ended without a sign-in link");
  });

  test("a failed login keeps its status and shows its last output, escaped", async () => {
    const { err } = capture();
    const status = await runMcpLogin(ENTRY, async ({ onOutput }) => {
      onOutput(Buffer.from(`${SIGN_IN}\n\x1b[31mtoken exchange failed\x1b[0m\n`));
      return { status: 7, interrupted: false };
    });
    expect(status).toBe(7);
    expect(err.join("\n")).toContain("  | token exchange failed");
    expect(err.join("\n")).not.toContain("\x1b[31mtoken");
  });

  test("Ctrl-C returns the signal's status and claims nothing", async () => {
    const { out, err } = capture();
    await expect(runMcpLogin(ENTRY, async () => ({ status: 130, interrupted: true }))).resolves.toBe(130);
    expect([...out, ...err]).toEqual([]);
  });

  test("a login that never ends is aborted at the deadline", async () => {
    vi.useFakeTimers();
    const { err } = capture();
    const running = runMcpLogin(ENTRY, ({ deadline }) => new Promise((resolve) => {
      deadline.addEventListener("abort", () => resolve({ status: 1, interrupted: false }));
    }));
    await vi.advanceTimersByTimeAsync(10 * 60_000);
    await expect(running).resolves.toBe(1);
    expect(err.join("\n")).toContain("stopped after 10 minutes");
  });
});
