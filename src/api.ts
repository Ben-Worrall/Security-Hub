// Typed wrappers around the Rust commands (src-tauri/src/commands.rs).
// The Rust side validates every input; this file only shapes the calls.

import { invoke } from "@tauri-apps/api/core";

import type { Job } from "./types";

export type AppInfo = {
  version: string;
  settingsPath: string;
  settingsError: string | null;
};

export type Result<T> = { ok: true; data: T } | { ok: false; error: string };

async function call<T>(command: string, args?: Record<string, unknown>): Promise<Result<T>> {
  try {
    return { ok: true, data: await invoke<T>(command, args) };
  } catch (err) {
    return { ok: false, error: typeof err === "string" ? err : "Something went wrong" };
  }
}

export const api = {
  submitJob: (tool: string, params: Record<string, unknown>) => call<Job>("submit_job", { tool, params }),
  getJob: (id: string) => call<Job>("get_job", { id }),
  listJobs: () => call<Job[]>("list_jobs"),
  cancelJob: (id: string) => call<Job>("cancel_job", { id }),
  appInfo: () => call<AppInfo>("app_info"),
};
