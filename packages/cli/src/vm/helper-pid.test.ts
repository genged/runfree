import { expect, test } from "vitest";

import { confinedHelperPid, type ProcFs } from "./helper-pid.ts";

function proc(files: Record<string, string>): ProcFs {
  return {
    readFile: (file) => {
      const text = files[file];
      if (text === undefined) throw new Error(`ENOENT ${file}`);
      return text;
    },
    readdir: (dir) => {
      const prefix = `${dir}/`;
      const names = new Set(Object.keys(files).filter((f) => f.startsWith(prefix)).map((f) => f.slice(prefix.length).split("/")[0] as string));
      if (names.size === 0) throw new Error(`ENOENT ${dir}`);
      return [...names];
    },
  };
}

test("finds the waiter's child running the helper binary, and nothing before it exec'd", () => {
  const files = {
    "/proc/10/task/10/children": "11 12",
    "/proc/11/cmdline": "/usr/bin/rfconfine\0run\0",
    "/proc/12/cmdline": "/usr/bin/qemu-system-x86_64\0-M\0",
  };
  expect(confinedHelperPid(10, "/usr/bin/qemu-system-x86_64", proc(files))).toBe(12);
  expect(confinedHelperPid(10, "/usr/bin/qemu-system-x86_64", proc({ ...files, "/proc/12/cmdline": "/usr/bin/rfconfine\0" }))).toBeUndefined();
  expect(confinedHelperPid(99, "/usr/bin/qemu-system-x86_64", proc(files))).toBeUndefined();
});
