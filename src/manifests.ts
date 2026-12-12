// Tool definitions used to build each tool's form. The Rust side has its
// own, authoritative validation (src-tauri/src/commands.rs).

export type ToolInput = {
  name: string;
  label: string;
  type: "target" | "ports" | "integer" | "boolean" | "consent";
  required?: boolean;
  default?: string | number | boolean;
  help?: string;
  min?: number;
  max?: number;
  placeholder?: string;
};

type FileInput = {
  accept: string;
  maxMb: number;
  hint: string;
  pasteLabel?: string; // also allow pasting text (emails)
};

export type ToolManifest = {
  id: string;
  name: string;
  category: "Recon" | "Traffic" | "Email";
  description: string;
  action: string;
  inputs: ToolInput[];
  file?: FileInput;
};

const target: ToolInput = {
  name: "target",
  label: "Target",
  type: "target",
  required: true,
  placeholder: "192.168.1.10, 192.168.1.0/28 or myhome.duckdns.org",
  help: "IPv4 address, CIDR range or hostname (DynDNS works)",
};
const allowPublic: ToolInput = {
  name: "allow_public",
  label: "I own this target or have permission to scan it",
  type: "consent",
  default: false,
  help: "Needed for public IPs and hostnames outside your local network. Public targets are scanned politely (fewer, slower connections). Scanning systems without permission is illegal in many countries.",
};
const timeout: ToolInput = { name: "timeout_ms", label: "Timeout (ms)", type: "integer", default: 500, min: 50, max: 5000 };
const concurrency: ToolInput = {
  name: "concurrency",
  label: "Parallel connections",
  type: "integer",
  default: 100,
  min: 1,
  max: 256,
};
const capture: FileInput = { accept: ".pcap,.pcapng,.cap", maxMb: 25, hint: "pcap or pcapng, up to 25 MB (Wireshark, tcpdump)" };

export const toolManifests: ToolManifest[] = [
  {
    id: "port-scanner",
    name: "Port Scanner",
    category: "Recon",
    description: "Find open TCP ports, grab service banners and identify what is running.",
    action: "Start scan",
    inputs: [
      target,
      allowPublic,
      { name: "ports", label: "Ports", type: "ports", default: "1-1024", help: "e.g. 22,80,443,8000-8100" },
      timeout,
      concurrency,
      { name: "grab_banners", label: "Grab service banners", type: "boolean", default: true },
    ],
  },
  {
    id: "vuln-scanner",
    name: "Vulnerability Scanner",
    category: "Recon",
    description: "Scan for open services, then check them for known vulnerable versions and risky setups. Saves a report.",
    action: "Start scan",
    inputs: [
      target,
      allowPublic,
      { name: "ports", label: "Ports", type: "ports", placeholder: "30 common ports", help: "Leave blank, or e.g. 1-1024" },
      timeout,
      concurrency,
      { name: "safe_checks", label: "Safe login checks", type: "boolean", default: true, help: "Tries anonymous FTP, Redis and VNC without a password" },
    ],
  },
  {
    id: "pcap-analyzer",
    name: "PCAP Analyzer",
    category: "Traffic",
    description: "Open a packet capture to see protocols, top talkers, conversations, DNS lookups and websites visited.",
    action: "Analyze",
    inputs: [],
    file: capture,
  },
  {
    id: "intrusion-detector",
    name: "Intrusion Detector",
    category: "Traffic",
    description: "Check a packet capture for port scans, ARP spoofing, cleartext passwords, DNS tunnelling and more.",
    action: "Detect",
    inputs: [],
    file: capture,
  },
  {
    id: "phishing-analyzer",
    name: "Phishing Analyzer",
    category: "Email",
    description: "Check an email's sender, authentication, links and attachments, and get a phishing score.",
    action: "Analyze",
    inputs: [],
    file: {
      accept: ".eml,.txt",
      maxMb: 10,
      hint: ".eml file, up to 10 MB (in most mail apps: Save as / Download message)",
      pasteLabel: "Or paste the raw email (with headers)",
    },
  },
];

export const getManifest = (id: string) => toolManifests.find((t) => t.id === id);
