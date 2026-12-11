import { BlockList } from "node:net";

import { ipv4ToInt } from "./net";

// Loopback plus the private (RFC 1918) ranges used by home labs.
const DEFAULT_ALLOWED_TARGETS = "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";

export type HubSettings = {
  allowed: BlockList;
  maxConcurrentJobs: number;
  maxActiveJobs: number;
  maxStoredJobs: number;
  jobTtlMs: number;
  jobTimeoutMs: number;
  maxHostsPerJob: number;
  maxProbesPerJob: number;
  maxResultBytes: number;
};

/** Parse "10.0.0.0/8,192.168.1.0/24" into a BlockList. Throws on anything invalid. */
export function parseAllowlist(raw: string): BlockList {
  const list = new BlockList();
  let count = 0;
  for (const part of raw.split(",").map((p) => p.trim()).filter(Boolean)) {
    const [ip = "", prefixText, extra] = part.split("/");
    const prefix = Number(prefixText);
    if (extra !== undefined || !/^\d{1,2}$/.test(prefixText ?? "") || prefix > 32) {
      throw new Error(`Invalid network in ALLOWED_TARGETS: ${part}`);
    }
    let base: number;
    try {
      base = ipv4ToInt(ip);
    } catch {
      throw new Error(`Invalid network in ALLOWED_TARGETS: ${part}`);
    }
    const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
    if (((base & mask) >>> 0) !== base) {
      throw new Error(`Host bits set in ALLOWED_TARGETS entry: ${part}`);
    }
    list.addSubnet(ip, prefix, "ipv4");
    count++;
  }
  if (count === 0) throw new Error("ALLOWED_TARGETS must contain at least one network");
  return list;
}

export const DEFAULT_SETTINGS = {
  allowedTargets: DEFAULT_ALLOWED_TARGETS,
  maxConcurrentJobs: 2,
  maxActiveJobs: 10,
  maxStoredJobs: 100,
  jobTtlSeconds: 3600,
  jobTimeoutSeconds: 300,
  maxHostsPerJob: 256,
  maxProbesPerJob: 20_000,
};

type RawSettings = typeof DEFAULT_SETTINGS;

const LIMITS: Record<Exclude<keyof RawSettings, "allowedTargets">, [number, number]> = {
  maxConcurrentJobs: [1, 8],
  maxActiveJobs: [1, 100],
  maxStoredJobs: [1, 10_000],
  jobTtlSeconds: [60, 7 * 24 * 3600],
  jobTimeoutSeconds: [5, 3600],
  maxHostsPerJob: [1, 65_536],
  maxProbesPerJob: [1, 1_000_000],
};

/**
 * Build settings from a user's settings.json (already parsed). Unknown keys
 * and out-of-range values throw, so a bad file is reported instead of
 * silently loosening the limits.
 */
export function buildSettings(overrides: unknown = {}): HubSettings {
  if (typeof overrides !== "object" || overrides === null || Array.isArray(overrides)) {
    throw new Error("settings.json must contain a JSON object");
  }
  const raw: RawSettings = { ...DEFAULT_SETTINGS };
  for (const [key, value] of Object.entries(overrides)) {
    if (key === "allowedTargets") {
      if (typeof value !== "string") throw new Error("allowedTargets must be a string");
      raw.allowedTargets = value;
    } else if (Object.hasOwn(LIMITS, key)) {
      const [min, max] = LIMITS[key as keyof typeof LIMITS];
      if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
        throw new Error(`${key} must be an integer between ${min} and ${max}`);
      }
      raw[key as keyof typeof LIMITS] = value;
    } else {
      throw new Error(`Unknown setting: ${key}`);
    }
  }
  if (raw.maxStoredJobs < raw.maxActiveJobs) throw new Error("maxStoredJobs must be at least maxActiveJobs");
  return {
    allowed: parseAllowlist(raw.allowedTargets),
    maxConcurrentJobs: raw.maxConcurrentJobs,
    maxActiveJobs: raw.maxActiveJobs,
    maxStoredJobs: raw.maxStoredJobs,
    jobTtlMs: raw.jobTtlSeconds * 1000,
    jobTimeoutMs: raw.jobTimeoutSeconds * 1000,
    maxHostsPerJob: raw.maxHostsPerJob,
    maxProbesPerJob: raw.maxProbesPerJob,
    maxResultBytes: 2 * 1024 * 1024,
  };
}
