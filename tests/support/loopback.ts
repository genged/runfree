import net from "node:net";

/**
 * True when 127.0.0.2 is a local address of this host. Every 127/8 address
 * is local on Linux; macOS has only 127.0.0.1 unless lo0 is aliased, and a
 * connect to 127.0.0.2 there hangs instead of being refused.
 */
export async function secondLoopbackIsLocal(): Promise<boolean> {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.once("error", () => resolve(false));
    s.listen(0, "127.0.0.2", () => s.close(() => resolve(true)));
  });
}
