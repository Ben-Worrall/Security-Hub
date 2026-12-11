// Auto-updates from GitHub Releases (configured in electron-builder.yml).
// electron-updater downloads over HTTPS and checks the file's SHA-512
// against the release's latest.yml before installing.

import { app, type BrowserWindow, ipcMain, type IpcMainInvokeEvent } from "electron";
import electronUpdater from "electron-updater";

import { CHANNELS, type UpdateStatus } from "@shared/api";

const { autoUpdater } = electronUpdater;
const CHECK_EVERY_MS = 6 * 60 * 60 * 1000;

export function setupUpdater(
  getWindow: () => BrowserWindow | null,
  isTrustedSender: (event: IpcMainInvokeEvent) => boolean,
): void {
  const send = (status: UpdateStatus) => getWindow()?.webContents.send(CHANNELS.updateStatus, status);

  ipcMain.handle(CHANNELS.installUpdate, (event) => {
    if (!isTrustedSender(event)) throw new Error("Untrusted sender");
    autoUpdater.quitAndInstall();
  });

  // Development builds have no release feed to check.
  if (!app.isPackaged) return;

  autoUpdater.autoDownload = true;
  autoUpdater.autoInstallOnAppQuit = true;
  autoUpdater.allowPrerelease = false;
  autoUpdater.allowDowngrade = false;

  autoUpdater.on("checking-for-update", () => send({ state: "checking" }));
  autoUpdater.on("update-available", (info) => send({ state: "available", version: info.version }));
  autoUpdater.on("update-not-available", () => send({ state: "idle" }));
  autoUpdater.on("download-progress", (p) => send({ state: "downloading", percent: Math.round(p.percent) }));
  autoUpdater.on("update-downloaded", (info) => send({ state: "ready", version: info.version }));
  autoUpdater.on("error", (err) => {
    console.error("Update error", err);
    send({ state: "error", message: "Update check failed" });
  });

  const check = () => void autoUpdater.checkForUpdates().catch(() => {});
  check();
  const timer = setInterval(check, CHECK_EVERY_MS);
  app.once("before-quit", () => clearInterval(timer));
}
