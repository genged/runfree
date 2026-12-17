// Canary probe for `bun-compat.ts`, run by `bun-compat.test.ts` under the
// declared Bun (and under Node for the reference values). Prints, as one JSON
// line, the `originSet` an h2 client session reports for a server on a
// default port (443) and on a non-default port (8443).
//
// Binding :443 needs privileges, so the server listens on an ephemeral port
// and the client socket reports the port the case names: both runtimes build
// `originSet` from the socket's `remotePort`.
//
//   <runtime> bun-compat-canary.test-harness.ts <cert> <key> raw|shim
import fs from "node:fs";
import http2 from "node:http2";
import type { AddressInfo } from "node:net";
import tls from "node:tls";

import { installHttp2OriginSetShim } from "./bun-compat.ts";

const [certPath, keyPath, mode] = process.argv.slice(2);
if (certPath === undefined || keyPath === undefined || (mode !== "raw" && mode !== "shim")) {
  process.stderr.write("usage: bun-compat-canary.test-harness.ts <cert> <key> raw|shim\n");
  process.exit(2);
}
if (mode === "shim") installHttp2OriginSetShim();

const server = http2.createSecureServer({ cert: fs.readFileSync(certPath), key: fs.readFileSync(keyPath) });
await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
const serverPort = (server.address() as AddressInfo).port;

function originSetFor(reportedPort: number): Promise<string[] | undefined> {
  return new Promise((resolve, reject) => {
    const session = http2.connect(`https://localhost:${reportedPort}`, {
      createConnection: () => {
        const socket = tls.connect({
          host: "127.0.0.1",
          port: serverPort,
          servername: "localhost",
          ALPNProtocols: ["h2"],
          rejectUnauthorized: false,
        });
        Object.defineProperty(socket, "remotePort", { get: () => reportedPort });
        return socket;
      },
    });
    session.once("remoteSettings", () => {
      const origins = session.originSet;
      session.close();
      resolve(origins === undefined ? undefined : [...origins]);
    });
    session.once("error", reject);
  });
}

const result = { defaultPort: await originSetFor(443), otherPort: await originSetFor(8443) };
server.close();
process.stdout.write(`${JSON.stringify(result)}\n`);
