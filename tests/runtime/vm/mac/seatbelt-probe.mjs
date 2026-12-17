// Probe for dialer-seatbelt.vm-mac.test.ts: run by node under
// `sandbox-exec -p <the dialer's Seatbelt profile>`, it tries one thing per
// argument and prints `name=allowed` or `name=denied (CODE)`. Plain ESM (no
// tsx): the profile lets it read only node, this folder and the loader.
//
// usage: node seatbelt-probe.mjs ACTION:ARG[:ARG]...
//   tcp:IP:PORT     TCP connect          listen:IP       TCP listen on port 0
//   unix:PATH       unix connect         bind:PATH       unix listen (removed after)
//   read:PATH       read a file          readdir:PATH    list a folder
//   write:PATH      create a file        exec:PATH       run a program
//   env             the environment's keys, as JSON

import childProcess from "node:child_process";
import fs from "node:fs";
import net from "node:net";

const describe = (error) => `denied (${error?.code ?? error?.message ?? String(error)})`;

function connect(options) {
  return new Promise((resolve) => {
    const s = net.connect(options);
    const timer = setTimeout(() => {
      s.destroy();
      resolve("denied (timeout)");
    }, 5_000);
    s.once("connect", () => {
      clearTimeout(timer);
      s.destroy();
      resolve("allowed");
    });
    s.once("error", (e) => {
      clearTimeout(timer);
      resolve(describe(e));
    });
  });
}

function listen(options, cleanup) {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.once("error", (e) => resolve(describe(e)));
    server.listen(options, () => {
      server.close();
      cleanup?.();
      resolve("allowed");
    });
  });
}

function sync(fn) {
  try {
    fn();
    return "allowed";
  } catch (e) {
    return describe(e);
  }
}

console.log("start=ok");
for (const arg of process.argv.slice(2)) {
  const [action, ...rest] = arg.split(":");
  const value = rest.join(":");
  let result;
  if (action === "tcp") {
    const i = value.lastIndexOf(":");
    result = await connect({ host: value.slice(0, i), port: Number(value.slice(i + 1)) });
  } else if (action === "listen") result = await listen({ host: value, port: 0 });
  else if (action === "unix") result = await connect({ path: value });
  else if (action === "bind") result = await listen({ path: value }, () => fs.rmSync(value, { force: true }));
  else if (action === "read") result = sync(() => fs.readFileSync(value));
  else if (action === "readdir") result = sync(() => fs.readdirSync(value));
  else if (action === "write") result = sync(() => fs.writeFileSync(value, "probe", { flag: "wx" }));
  else if (action === "exec") {
    const r = childProcess.spawnSync(value, ["-c", "exit 0"], { stdio: "ignore" });
    result = r.error ? describe(r.error) : r.status === 0 ? "allowed" : `denied (status ${r.status})`;
  } else if (action === "env") result = JSON.stringify(Object.keys(process.env).sort());
  else result = `unknown action ${action}`;
  console.log(`${arg}=${result}`);
}
