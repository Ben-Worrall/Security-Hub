import { getManifest, type ToolInput, type ToolManifest } from "@shared/manifests";

import type { HubSettings } from "./config";
import { InputError, parsePorts, parseTarget } from "./net";
import { runScan, validateScan, type ScanParams, type ToolContext } from "./port-scanner";

type Params = Record<string, unknown>;

export type ServerTool = {
  manifest: ToolManifest;
  validate?: (params: Params, settings: HubSettings) => void;
  run: (params: Params, ctx: ToolContext) => Promise<Record<string, unknown>>;
};

// Only tools listed here can run on the server. Each id must also exist in
// the shared manifests with runtime "local".
const SERVER_TOOLS: Record<string, Omit<ServerTool, "manifest">> = {
  "port-scanner": {
    validate: (p, s) => validateScan(p as ScanParams, s),
    run: (p, ctx) => runScan(p as ScanParams, ctx),
  },
};

export function getServerTool(id: string): ServerTool | undefined {
  if (!Object.hasOwn(SERVER_TOOLS, id)) return undefined; // no prototype keys like "__proto__"
  const entry = SERVER_TOOLS[id];
  const manifest = getManifest(id);
  if (!entry || manifest?.runtime !== "local") return undefined;
  return { manifest, ...entry };
}

/** Check user input against the manifest. Unknown fields are rejected. */
export function validateParams(tool: ServerTool, params: unknown, settings: HubSettings): Params {
  if (typeof params !== "object" || params === null || Array.isArray(params)) {
    throw new InputError("params must be an object");
  }
  const input = params as Params;
  const known = new Set(tool.manifest.inputs.map((i) => i.name));
  const unknown = Object.keys(input).filter((k) => !known.has(k));
  if (unknown.length) throw new InputError(`Unknown field(s): ${unknown.sort().join(", ")}`);

  const clean: Params = {};
  for (const spec of tool.manifest.inputs) {
    const value = Object.hasOwn(input, spec.name) ? input[spec.name] : spec.default;
    if (value === undefined || value === null || value === "") {
      if (spec.required) throw new InputError(`${spec.label} is required`);
      continue;
    }
    clean[spec.name] = validateValue(spec, value, settings);
  }
  tool.validate?.(clean, settings);
  return clean;
}

function validateValue(spec: ToolInput, value: unknown, settings: HubSettings): unknown {
  switch (spec.type) {
    case "target":
      return parseTarget(value, settings.allowed, settings.maxHostsPerJob);
    case "ports":
      return parsePorts(value);
    case "boolean":
      if (typeof value !== "boolean") throw new InputError(`${spec.label} must be true or false`);
      return value;
    case "integer":
      if (typeof value !== "number" || !Number.isInteger(value)) {
        throw new InputError(`${spec.label} must be a whole number`);
      }
      if (spec.min !== undefined && value < spec.min) throw new InputError(`${spec.label} must be at least ${spec.min}`);
      if (spec.max !== undefined && value > spec.max) throw new InputError(`${spec.label} must be at most ${spec.max}`);
      return value;
  }
}
