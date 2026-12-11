// Runs in an isolated, sandboxed context. Exposes a small, fixed API to the
// window. The raw ipcRenderer object is never exposed.

import { contextBridge, ipcRenderer, type IpcRendererEvent } from "electron";

import { CHANNELS, type HubApi, type UpdateStatus } from "@shared/api";

const api: HubApi = {
  submitJob: (tool, params) => ipcRenderer.invoke(CHANNELS.submitJob, tool, params),
  getJob: (id) => ipcRenderer.invoke(CHANNELS.getJob, id),
  listJobs: () => ipcRenderer.invoke(CHANNELS.listJobs),
  cancelJob: (id) => ipcRenderer.invoke(CHANNELS.cancelJob, id),
  appInfo: () => ipcRenderer.invoke(CHANNELS.appInfo),
  installUpdate: () => ipcRenderer.invoke(CHANNELS.installUpdate),
  onUpdateStatus: (callback) => {
    const listener = (_event: IpcRendererEvent, status: UpdateStatus) => callback(status);
    ipcRenderer.on(CHANNELS.updateStatus, listener);
    // Returned unsubscribe function, so listeners never pile up.
    return () => ipcRenderer.removeListener(CHANNELS.updateStatus, listener);
  },
};

contextBridge.exposeInMainWorld("hub", api);
