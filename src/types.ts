// Shapes returned by the Rust commands (src-tauri/src).

type JobStatus = "queued" | "running" | "succeeded" | "failed" | "cancelled";

export type Job = {
  id: string;
  tool: string;
  status: JobStatus;
  created_at: number;
  started_at: number | null;
  finished_at: number | null;
  error: string | null;
  result?: Record<string, unknown> | null;
};

type OpenPort = { host: string; port: number; service: string; banner: string | null };

export type PortScanResult = {
  summary: {
    hosts: number;
    ports_per_host: number;
    open: number;
    closed: number;
    filtered: number;
    duration_s: number;
    complete: boolean;
    target?: string;
    permission_confirmed?: string;
  };
  open_ports: OpenPort[];
};

export type VulnResult = {
  summary: {
    hosts: number;
    open_ports: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    risk: string;
    duration_s: number;
    complete: boolean;
    safe_checks: boolean;
    target?: string;
    permission_confirmed?: string;
  };
  findings: {
    host: string;
    port: number;
    severity: "critical" | "high" | "medium" | "low";
    title: string;
    description: string;
    remediation: string;
    evidence: string | null;
    references: string[];
  }[];
  open_ports: OpenPort[];
};

type Count = { name: string; packets: number; bytes: number };
type Named = { name: string; count: number };

export type PcapResult = {
  summary: {
    format: string;
    link_types: string[];
    packets: number;
    bytes: number;
    start: number | null;
    end: number | null;
    duration_s: number;
    warning: string | null;
    complete: boolean;
  };
  protocols: Count[];
  top_talkers: Count[];
  conversations: { a: string; b: string; protocol: string; packets: number; bytes: number }[];
  top_ports: Count[];
  dns_queries: Named[];
  tls_servers: Named[];
  http_requests: Named[];
};

export type IdsResult = {
  summary: { packets: number; format: string; high: number; medium: number; warning: string | null; complete: boolean };
  alerts: {
    rule: string;
    severity: "high" | "medium";
    title: string;
    detail: string;
    source: string | null;
    target: string | null;
    first_seen: number;
    count: number;
  }[];
  rules: string[];
};

export type EmailResult = {
  summary: {
    subject: string;
    from_name: string;
    from_address: string;
    reply_to: string | null;
    return_path: string | null;
    to: string;
    date: string;
    score: number;
    verdict: string;
  };
  authentication: { spf: string | null; dkim: string | null; dmarc: string | null };
  received: { from: string; by: string; date: string }[];
  links: { url: string; host: string; text: string | null; flags: string[] }[];
  attachments: { filename: string; content_type: string; size: number; flags: string[] }[];
  findings: { severity: "high" | "medium" | "low" | "info"; title: string; detail: string; points: number }[];
};

export type HistoryEntry = {
  id: string;
  tool: string;
  status: JobStatus;
  created_at: number;
  finished_at: number | null;
  label: string;
};

type DiffPort = { host: string; port: number; service: string; banner: string | null };
type DiffFinding = { host: string; port: number; severity: string; title: string };

export type ScanDiff = {
  opened: DiffPort[];
  closed: DiffPort[];
  changed: { before: DiffPort; after: DiffPort }[];
  unchanged: number;
  new_findings: DiffFinding[];
  fixed_findings: DiffFinding[];
  both_complete: boolean;
  same_target: boolean;
};
