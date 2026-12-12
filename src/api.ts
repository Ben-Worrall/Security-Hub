// Typed wrappers around the Rust commands (src-tauri/src/commands.rs).
// The Rust side validates every input; this file only shapes the calls.

import { invoke } from "@tauri-apps/api/core";

import type { HistoryEntry, Job, ScanDiff } from "./types";

export type AppInfo = {
  version: string;
  settingsPath: string;
  settingsError: string | null;
  historyEnabled: boolean;
};

export type Result<T> = { ok: true; data: T } | { ok: false; error: string };

async function call<T>(
  command: string,
  args?: Record<string, unknown> | Uint8Array,
  options?: { headers: Record<string, string> },
): Promise<Result<T>> {
  try {
    return { ok: true, data: await invoke<T>(command, args, options) };
  } catch (err) {
    return { ok: false, error: typeof err === "string" ? err : "Something went wrong" };
  }
}

export const api = {
  submitJob: (tool: string, params: Record<string, unknown>) => call<Job>("submit_job", { tool, params }),
  // File contents travel as the raw request body; the tool name rides in a header.
  submitFile: (tool: string, bytes: Uint8Array) => call<Job>("submit_file", bytes, { headers: { "x-tool": tool } }),
  saveReport: (id: string, format: "html" | "md" | "json") => call<string>("save_report", { id, format }),
  getJob: (id: string) => call<Job>("get_job", { id }),
  listJobs: () => call<Job[]>("list_jobs"),
  cancelJob: (id: string) => call<Job>("cancel_job", { id }),
  appInfo: () => call<AppInfo>("app_info"),
  listHistory: () => call<HistoryEntry[]>("list_history"),
  deleteHistory: (id: string) => call<null>("delete_history", { id }),
  clearHistory: () => call<null>("clear_history"),
  compareScans: (oldId: string, newId: string) => call<ScanDiff>("compare_scans", { oldId, newId }),
};
