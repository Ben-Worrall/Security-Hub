// The only functions the window can call in the main process. Exposed by
// the preload script through contextBridge; there is no other way in.

import type { Job } from "./types";

export type UpdateStatus =
  | { state: "idle" }
  | { state: "checking" }
  | { state: "available"; version: string }
  | { state: "downloading"; percent: number }
  | { state: "ready"; version: string }
  | { state: "error"; message: string };

export type AppInfo = {
  version: string;
  settingsPath: string;
  settingsError: string | null;
};

export type Result<T> = { ok: true; data: T } | { ok: false; error: string };

export type HubApi = {
  submitJob(tool: string, params: Record<string, unknown>): Promise<Result<Job>>;
  getJob(id: string): Promise<Result<Job>>;
  listJobs(): Promise<Result<Job[]>>;
  cancelJob(id: string): Promise<Result<Job>>;
  appInfo(): Promise<AppInfo>;
  onUpdateStatus(callback: (status: UpdateStatus) => void): () => void;
  installUpdate(): Promise<void>;
};

export const CHANNELS = {
  submitJob: "hub:submit-job",
  getJob: "hub:get-job",
  listJobs: "hub:list-jobs",
  cancelJob: "hub:cancel-job",
  appInfo: "app:info",
  updateStatus: "update:status",
  installUpdate: "update:install",
} as const;
