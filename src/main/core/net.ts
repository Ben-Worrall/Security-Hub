// Validation of scan targets and port lists.
//
// Targets are IPv4 addresses or CIDR ranges only. Hostnames are rejected on
// purpose: resolving them would let a name point at an address outside the
// allowlist after validation (DNS rebinding).

import type { BlockList } from "node:net";

/** User input that failed validation. The message is safe to show. */
export class InputError extends Error {}

const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export function ipv4ToInt(ip: string): number {
  if (!IPV4_RE.test(ip)) throw new InputError("Not an IPv4 address");
  return ip.split(".").reduce((acc, octet) => ((acc << 8) | Number(octet)) >>> 0, 0);
}

const intToIpv4 = (n: number) =>
  [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");

export function parseTarget(raw: unknown, allowed: BlockList, maxHosts: number): string[] {
  if (typeof raw !== "string") throw new InputError("Target must be a string");
  const text = raw.trim();
  if (text.includes(":")) throw new InputError("IPv6 targets are not supported yet");
  if (!text || text.length > 18 || !/^[0-9./]+$/.test(text)) {
    throw new InputError("Target must be an IPv4 address or CIDR range (no hostnames)");
  }

  const [ipText = "", prefixText, extra] = text.split("/");
  if (extra !== undefined) throw new InputError("Invalid CIDR range");
  let ip: number;
  try {
    ip = ipv4ToInt(ipText);
  } catch {
    throw new InputError("Target must be an IPv4 address or CIDR range (no hostnames)");
  }
  const prefix = prefixText === undefined ? 32 : Number(prefixText);
  if (prefixText !== undefined && (!/^\d{1,2}$/.test(prefixText) || prefix > 32)) {
    throw new InputError("CIDR prefix must be between 0 and 32");
  }

  // Count before expanding, so a huge range is never built in memory.
  const size = 2 ** (32 - prefix);
  if (size > maxHosts + 2) throw new InputError(`Target range is too large (max ${maxHosts} hosts)`);

  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  const network = (ip & mask) >>> 0;
  // /31 and /32 have no network/broadcast address to skip.
  const first = prefix >= 31 ? network : network + 1;
  const last = prefix >= 31 ? network + size - 1 : network + size - 2;

  const hosts: string[] = [];
  for (let n = first; n <= last; n++) hosts.push(intToIpv4(n));
  if (hosts.length > maxHosts) throw new InputError(`Target range is too large (max ${maxHosts} hosts)`);
  if (!hosts.every((h) => allowed.check(h, "ipv4"))) {
    throw new InputError("Target is outside the allowed networks");
  }
  return hosts;
}

const MAX_PORT_SPEC_LENGTH = 512;

/** Parse "22,80,8000-8100" into a sorted list of unique ports. */
export function parsePorts(raw: unknown, maxPorts = 65_535): number[] {
  if (typeof raw !== "string") throw new InputError("Ports must be a string such as '22,80,1000-2000'");
  const text = raw.trim();
  if (!text || text.length > MAX_PORT_SPEC_LENGTH || !/^[0-9,\- ]+$/.test(text)) {
    throw new InputError("Ports must look like '22,80,1000-2000'");
  }

  const ports = new Set<number>();
  for (const part of text.replaceAll(" ", "").split(",")) {
    if (!part) continue;
    const bounds = part.split("-");
    if (bounds.length > 2 || bounds.some((b) => b === "")) throw new InputError(`Invalid port range: ${part}`);
    const start = Number(bounds[0]);
    const end = Number(bounds[1] ?? bounds[0]);
    if (start > end) throw new InputError(`Invalid port range: ${part}`);
    if (start < 1 || end > 65_535) throw new InputError("Ports must be between 1 and 65535");
    if (ports.size + (end - start + 1) > maxPorts) throw new InputError(`Too many ports (max ${maxPorts})`);
    for (let p = start; p <= end; p++) ports.add(p);
  }
  if (ports.size === 0) throw new InputError("No ports given");
  return [...ports].sort((a, b) => a - b);
}
