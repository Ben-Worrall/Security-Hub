import { ipcMain, type IpcMainInvokeEvent } from "electron";

import { CHANNELS, type AppInfo, type Result } from "@shared/api";

import type { HubSettings } from "./core/config";
import { JobManager, QueueFullError } from "./core/jobs";
import { InputError } from "./core/net";
import { getServerTool, validateParams } from "./core/tools";

const JOB_ID_RE = /^[A-Za-z0-9_-]{16,32}$/;

type Options = {
  settings: HubSettings;
  appInfo: AppInfo;
  isTrustedSender: (event: IpcMainInvokeEvent) => boolean;
};

const fail = (error: string): Result<never> => ({ ok: false, error });

export function registerIpc({ settings, appInfo, isTrustedSender }: Options): void {
  const jobs = new JobManager(settings);

  // Every handler first checks the message came from our own window, so a
  // stray frame or injected page cannot drive the scanner.
  const handle = <A extends unknown[], R>(channel: string, fn: (...args: A) => R) => {
    ipcMain.handle(channel, (event, ...args) => {
      if (!isTrustedSender(event)) throw new Error("Untrusted sender");
      return fn(...(args as A));
    });
  };

  handle(CHANNELS.submitJob, (tool: unknown, params: unknown) => {
    if (typeof tool !== "string" || tool.length > 64) return fail("Unknown tool");
    const serverTool = getServerTool(tool);
    if (!serverTool) return fail("Unknown tool");
    try {
      return { ok: true, data: jobs.submit(serverTool, validateParams(serverTool, params, settings)) };
    } catch (err) {
      if (err instanceof InputError || err instanceof QueueFullError) return fail(err.message);
      throw err;
    }
  });

  handle(CHANNELS.getJob, (id: unknown) => {
    if (typeof id !== "string" || !JOB_ID_RE.test(id)) return fail("Invalid job id");
    const job = jobs.get(id);
    return job ? { ok: true, data: job } : fail("Job not found");
  });

  handle(CHANNELS.listJobs, () => ({ ok: true, data: jobs.list() }));

  handle(CHANNELS.cancelJob, (id: unknown) => {
    if (typeof id !== "string" || !JOB_ID_RE.test(id)) return fail("Invalid job id");
    const job = jobs.cancel(id);
    return job ? { ok: true, data: job } : fail("Job not found");
  });

  handle(CHANNELS.appInfo, () => appInfo);
}
