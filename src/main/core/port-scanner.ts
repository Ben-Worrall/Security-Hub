// TCP connect port scanner.
//
// Uses ordinary TCP connections (no raw sockets), so it needs no admin
// rights and works the same on Windows, macOS, Linux and in Docker.

import { Socket } from "node:net";

import type { PortScanResult } from "@shared/types";

import type { HubSettings } from "./config";
import { InputError, ipv4ToInt } from "./net";

const MAX_BANNER_BYTES = 512;
const MAX_BANNER_CHARS = 200;
const BANNER_TIMEOUT_MS = 1000;
const HTTP_PORTS = new Set([80, 8000, 8008, 8080, 8888]);

const COMMON_SERVICES: Record<number, string> = {
  21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
  110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
  443: "https", 445: "microsoft-ds", 465: "smtps", 587: "submission",
  993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 2049: "nfs",
  3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis",
  8000: "http-alt", 8080: "http-proxy", 8443: "https-alt", 9200: "elasticsearch",
  27017: "mongodb",
};

const BANNER_HINTS: [string, string][] = [
  ["SSH-", "ssh"],
  ["HTTP/", "http"],
  ["220", "ftp/smtp"],
  ["+OK", "pop3"],
  ["* OK", "imap"],
  ["RFB ", "vnc"],
];

type ProbeState = "open" | "closed" | "filtered";
export type ScanParams = {
  target: string[];
  ports: number[];
  timeout_ms: number;
  concurrency: number;
  grab_banners: boolean;
};
export type ToolContext = { shouldStop: () => boolean };

/** Keep printable ASCII only, so a hostile service cannot inject markup or control codes. */
export function sanitizeBanner(raw: Buffer): string | null {
  let text = "";
  for (const byte of raw) text += byte >= 32 && byte < 127 ? String.fromCharCode(byte) : " ";
  const cleaned = text.split(/\s+/).filter(Boolean).join(" ").slice(0, MAX_BANNER_CHARS);
  return cleaned || null;
}

export function guessService(port: number, banner: string | null): string {
  if (banner) {
    for (const [prefix, name] of BANNER_HINTS) if (banner.startsWith(prefix)) return name;
  }
  return COMMON_SERVICES[port] ?? "unknown";
}

function probe(
  host: string,
  port: number,
  timeoutMs: number,
  grabBanner: boolean,
): Promise<{ state: ProbeState; banner: string | null }> {
  return new Promise((resolve) => {
    const socket = new Socket();
    const chunks: Buffer[] = [];
    let size = 0;
    let connected = false;
    let sentHttp = false;
    let settled = false;
    let timer: NodeJS.Timeout | undefined;

    // Every path ends here, so the socket and timer are always released.
    const finish = (state: ProbeState) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.removeAllListeners();
      socket.on("error", () => {}); // swallow late errors from destroy()
      socket.destroy();
      resolve({ state, banner: state === "open" && size > 0 ? sanitizeBanner(Buffer.concat(chunks)) : null });
    };

    const arm = (ms: number, onTimeout: () => void) => {
      clearTimeout(timer);
      timer = setTimeout(onTimeout, ms);
    };

    const onBannerTimeout = () => {
      // Silent HTTP servers wait for a request: send a minimal one, once.
      if (size === 0 && !sentHttp && HTTP_PORTS.has(port)) {
        sentHttp = true;
        socket.write("HEAD / HTTP/1.0\r\n\r\n");
        arm(BANNER_TIMEOUT_MS, () => finish("open"));
        return;
      }
      finish("open");
    };

    socket.on("connect", () => {
      connected = true;
      if (!grabBanner) return finish("open");
      arm(BANNER_TIMEOUT_MS, onBannerTimeout);
    });
    socket.on("data", (chunk: Buffer) => {
      const room = MAX_BANNER_BYTES - size;
      chunks.push(chunk.subarray(0, room));
      size += Math.min(chunk.length, room);
      if (size >= MAX_BANNER_BYTES) finish("open");
    });
    socket.on("end", () => finish("open"));
    socket.on("error", (err: NodeJS.ErrnoException) => {
      if (connected) return finish("open");
      finish(err.code === "ECONNREFUSED" || err.code === "ECONNRESET" ? "closed" : "filtered");
    });

    arm(timeoutMs, () => finish(connected ? "open" : "filtered"));
    socket.connect({ host, port });
  });
}

/** Called before the job is queued. */
export function validateScan(params: ScanParams, settings: HubSettings): void {
  const probes = params.target.length * params.ports.length;
  if (probes > settings.maxProbesPerJob) {
    throw new InputError(
      `This scan needs ${probes} probes; the limit is ${settings.maxProbesPerJob}. Use fewer hosts or ports.`,
    );
  }
}

export async function runScan(params: ScanParams, ctx: ToolContext): Promise<PortScanResult> {
  const { target: hosts, ports } = params;
  const total = hosts.length * ports.length;
  const started = performance.now();
  const open: PortScanResult["open_ports"] = [];
  let closed = 0;
  let filtered = 0;
  let next = 0;

  // A fixed pool of workers pulls probes from a shared counter, so at most
  // `concurrency` sockets are open at once and memory stays flat.
  const worker = async () => {
    while (next < total && !ctx.shouldStop()) {
      const i = next++;
      // i < total, so both indexes are always in range.
      const host = hosts[Math.floor(i / ports.length)]!;
      const port = ports[i % ports.length]!;
      const res = await probe(host, port, params.timeout_ms, params.grab_banners);
      if (res.state === "open") open.push({ host, port, service: guessService(port, res.banner), banner: res.banner });
      else if (res.state === "closed") closed++;
      else filtered++;
    }
  };
  await Promise.all(Array.from({ length: Math.min(params.concurrency, total) }, worker));

  open.sort((a, b) => ipv4ToInt(a.host) - ipv4ToInt(b.host) || a.port - b.port);
  return {
    summary: {
      hosts: hosts.length,
      ports_per_host: ports.length,
      open: open.length,
      closed,
      filtered,
      duration_s: Math.round((performance.now() - started) / 10) / 100,
      // Complete only if every probe ran (false after cancel or timeout).
      complete: open.length + closed + filtered === total,
    },
    open_ports: open,
  };
}
