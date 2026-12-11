// Tool manifests: shared by the browser (to build forms) and the server (to
// validate input). This file must not import any server-only code.

export type ToolInput = {
  name: string;
  label: string;
  type: "target" | "ports" | "integer" | "boolean";
  required?: boolean;
  default?: string | number | boolean;
  help?: string;
  min?: number;
  max?: number;
};

export type ToolManifest = {
  id: string;
  name: string;
  version: string;
  category: string;
  description: string;
  /**
   * "local": runs on the hub server and needs network access, so it only
   * works when the app runs on your own machine (HUB_MODE=private).
   * "browser": runs entirely in the visitor's browser (works on Vercel).
   */
  runtime: "local" | "browser";
  inputs: ToolInput[];
};

export const toolManifests: ToolManifest[] = [
  {
    id: "port-scanner",
    name: "Port Scanner",
    version: "0.1.0",
    category: "recon",
    description:
      "Multi-threaded TCP connect scanner with banner grabbing and service detection. Only scans targets inside the allowed networks.",
    runtime: "local",
    inputs: [
      {
        name: "target",
        label: "Target",
        type: "target",
        required: true,
        help: "An IPv4 address or CIDR range in your lab, e.g. 192.168.1.10 or 192.168.1.0/28",
      },
      {
        name: "ports",
        label: "Ports",
        type: "ports",
        default: "1-1024",
        help: "Comma-separated ports and ranges, e.g. 22,80,443,8000-8100",
      },
      { name: "timeout_ms", label: "Connect timeout (ms)", type: "integer", default: 500, min: 50, max: 5000 },
      { name: "concurrency", label: "Parallel connections", type: "integer", default: 100, min: 1, max: 256 },
      { name: "grab_banners", label: "Grab service banners", type: "boolean", default: true },
    ],
  },
];

export const getManifest = (id: string) => toolManifests.find((t) => t.id === id);
