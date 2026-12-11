import { createServer, type Server } from "node:net";

import { buildSettings, type HubSettings } from "../src/main/core/config";

export const settings = (overrides: Record<string, unknown> = {}): HubSettings =>
  buildSettings({ allowedTargets: "127.0.0.0/8,10.0.0.0/8", ...overrides });

/** Local TCP server that sends a hostile-looking banner, then closes. */
export async function bannerServer(): Promise<{ port: number; close: () => Promise<void> }> {
  const server: Server = createServer((socket) => {
    socket.on("error", () => {});
    socket.end(Buffer.from("SSH-2.0-TestServer\r\n\x1b[31m<script>x</script>"));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("no port");
  return {
    port: address.port,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

/** A port with nothing listening on it. */
export async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  await new Promise((resolve) => server.close(resolve));
  if (!address || typeof address === "string") throw new Error("no port");
  return address.port;
}

/** Count open sockets/timers/handles in this process (for leak checks). */
export const activeResources = () =>
  process.getActiveResourcesInfo().filter((r) => r === "TCPSocketWrap" || r === "Timeout").length;
