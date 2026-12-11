// Main process: creates the window, applies Electron's security checklist,
// serves the UI from a private app:// protocol and wires up IPC and updates.
// https://www.electronjs.org/docs/latest/tutorial/security

import { readFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { extname, join, resolve, sep } from "node:path";

import { app, BrowserWindow, type IpcMainInvokeEvent, protocol, session, shell } from "electron";

import { buildSettings, DEFAULT_SETTINGS, type HubSettings } from "./core/config";
import { registerIpc } from "./ipc";
import { setupUpdater } from "./updater";

const APP_ORIGIN = "app://bundle";
const RENDERER_ROOT = resolve(join(__dirname, "../renderer"));
const DEV_URL = !app.isPackaged ? process.env.ELECTRON_RENDERER_URL : undefined;

// Strict CSP: only our own bundled scripts and styles, no network access
// from the page at all (all scanning happens in the main process).
const CSP = DEV_URL
  ? // The Vite dev server needs inline scripts and a websocket for hot reload.
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws:; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
  : "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const MIME: Record<string, string> = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".css": "text/css",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
};

// Must run before the app is ready.
protocol.registerSchemesAsPrivileged([
  { scheme: "app", privileges: { standard: true, secure: true } },
]);
app.enableSandbox(); // every renderer runs in Chromium's OS-level sandbox

let mainWindow: BrowserWindow | null = null;

function isTrustedSender(event: IpcMainInvokeEvent): boolean {
  const url = event.senderFrame?.url ?? "";
  if (event.sender !== mainWindow?.webContents) return false;
  if (DEV_URL) return url.startsWith(DEV_URL);
  return url.startsWith(`${APP_ORIGIN}/`);
}

/** Serve files from the built UI folder only. Blocks path traversal. */
function registerAppProtocol(): void {
  protocol.handle("app", async (request) => {
    const url = new URL(request.url);
    if (url.host !== "bundle") return new Response("Not found", { status: 404 });
    let pathname: string;
    try {
      pathname = decodeURIComponent(url.pathname);
    } catch {
      return new Response("Bad request", { status: 400 });
    }
    const file = resolve(RENDERER_ROOT, `.${pathname === "/" ? "/index.html" : pathname}`);
    if (!file.startsWith(RENDERER_ROOT + sep)) return new Response("Not found", { status: 404 });
    try {
      const body = await readFile(file);
      return new Response(body, {
        headers: {
          "Content-Type": MIME[extname(file)] ?? "application/octet-stream",
          "Content-Security-Policy": CSP,
          "X-Content-Type-Options": "nosniff",
        },
      });
    } catch {
      return new Response("Not found", { status: 404 });
    }
  });
}

function hardenSession(): void {
  const ses = session.defaultSession;
  // The app needs no camera, microphone, notifications, location, etc.
  ses.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
  ses.setPermissionCheckHandler(() => false);
  if (DEV_URL) {
    ses.webRequest.onHeadersReceived((details, callback) => {
      callback({ responseHeaders: { ...details.responseHeaders, "Content-Security-Policy": [CSP] } });
    });
  }
}

function createWindow(): void {
  mainWindow = new BrowserWindow({
    width: 1200,
    height: 800,
    minWidth: 800,
    minHeight: 560,
    backgroundColor: "#0b0f14",
    title: "Security Hub",
    show: false,
    webPreferences: {
      preload: join(__dirname, "../preload/index.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      webviewTag: false,
      spellcheck: false,
      disableBlinkFeatures: "Auxclick", // no middle-click link opening
      devTools: !app.isPackaged,
    },
  });
  mainWindow.removeMenu();
  mainWindow.once("ready-to-show", () => mainWindow?.show());
  mainWindow.on("closed", () => {
    mainWindow = null;
  });
  void mainWindow.loadURL(DEV_URL ?? `${APP_ORIGIN}/index.html`);
}

// Sites links may open in the user's normal browser. Everything else is ignored.
const EXTERNAL_HOSTS = new Set(["github.com"]);

function openExternalSafely(raw: string): void {
  try {
    const url = new URL(raw);
    if (url.protocol === "https:" && EXTERNAL_HOSTS.has(url.hostname)) void shell.openExternal(url.href);
  } catch {
    // not a valid URL: ignore
  }
}

// Block navigation and new windows from any page.
app.on("web-contents-created", (_event, contents) => {
  contents.on("will-navigate", (event) => event.preventDefault());
  contents.on("will-attach-webview", (event) => event.preventDefault());
  contents.setWindowOpenHandler(({ url }) => {
    openExternalSafely(url);
    return { action: "deny" };
  });
});

function loadSettings(): { settings: HubSettings; path: string; error: string | null } {
  const path = join(app.getPath("userData"), "settings.json");
  try {
    const text = readFileSync(path, "utf8"); // startup only; tiny file
    return { settings: buildSettings(JSON.parse(text)), path, error: null };
  } catch (err) {
    const missing = (err as NodeJS.ErrnoException).code === "ENOENT";
    return {
      // A bad file falls back to the safe defaults, never to looser limits.
      settings: buildSettings(DEFAULT_SETTINGS),
      path,
      error: missing ? null : `settings.json ignored: ${(err as Error).message}`,
    };
  }
}

// Only one copy of the app at a time.
if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on("second-instance", () => {
    if (mainWindow?.isMinimized()) mainWindow.restore();
    mainWindow?.focus();
  });

  void app.whenReady().then(() => {
    const { settings, path, error } = loadSettings();
    registerAppProtocol();
    hardenSession();
    registerIpc({
      settings,
      appInfo: { version: app.getVersion(), settingsPath: path, settingsError: error },
      isTrustedSender,
    });
    setupUpdater(() => mainWindow, isTrustedSender);
    createWindow();
    app.on("activate", () => {
      if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
  });

  app.on("window-all-closed", () => {
    if (process.platform !== "darwin") app.quit();
  });
}
