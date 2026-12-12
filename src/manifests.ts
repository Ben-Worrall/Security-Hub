// Tool definitions used to build each tool's form. The Rust side has its
// own, authoritative validation (src-tauri/src/commands.rs).

export type ToolInput = {
  name: string;
  label: string;
  type: "target" | "ports" | "integer" | "boolean";
  required?: boolean;
  default?: string | number | boolean;
  help?: string;
  min?: number;
  max?: number;
  placeholder?: string;
};

export type ToolManifest = {
  id: string;
  name: string;
  category: string;
  description: string;
  inputs: ToolInput[];
};

export const toolManifests: ToolManifest[] = [
  {
    id: "port-scanner",
    name: "Port Scanner",
    category: "Recon",
    description: "Find open TCP ports, grab service banners and identify what is running.",
    inputs: [
      {
        name: "target",
        label: "Target",
        type: "target",
        required: true,
        placeholder: "192.168.1.10 or 192.168.1.0/28",
        help: "IPv4 address or CIDR range inside your lab",
      },
      { name: "ports", label: "Ports", type: "ports", default: "1-1024", help: "e.g. 22,80,443,8000-8100" },
      { name: "timeout_ms", label: "Timeout (ms)", type: "integer", default: 500, min: 50, max: 5000 },
      { name: "concurrency", label: "Parallel connections", type: "integer", default: 100, min: 1, max: 256 },
      { name: "grab_banners", label: "Grab service banners", type: "boolean", default: true },
    ],
  },
];

export const getManifest = (id: string) => toolManifests.find((t) => t.id === id);
