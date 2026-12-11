// Shapes passed between the app's main process and its window.

export type JobStatus = "queued" | "running" | "succeeded" | "failed" | "cancelled";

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

export type PortScanResult = {
  summary: {
    hosts: number;
    ports_per_host: number;
    open: number;
    closed: number;
    filtered: number;
    duration_s: number;
    complete: boolean;
  };
  open_ports: { host: string; port: number; service: string; banner: string | null }[];
};
