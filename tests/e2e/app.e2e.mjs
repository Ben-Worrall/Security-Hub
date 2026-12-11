// End-to-end checks against the built app (run: npm run build && npm run e2e).
// Launches the real Electron app with Playwright and tests security controls
// and a full scan through the UI.

import assert from "node:assert/strict";
import { createServer } from "node:net";
import { mkdirSync } from "node:fs";
import { createRequire } from "node:module";

// Playwright is resolved from the machine-wide install (NODE_PATH).
const require = createRequire(import.meta.url);
const { _electron: electron } = require("playwright");
const electronPath = require("electron"); // path to this project's Electron binary

const results = [];
const check = async (name, fn) => {
  console.log(`... ${name}`);
  try {
    await fn();
    results.push(["PASS", name]);
  } catch (err) {
    results.push(["FAIL", name, err.message]);
  }
};

// A local service for the scanner to find.
const server = createServer((s) => {
  s.on("error", () => {});
  s.end("SSH-2.0-E2E-Test\r\n");
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const port = server.address().port;

const app = await electron.launch({
  executablePath: electronPath,
  args: ["."],
});
console.log("launched");
const win = await app.firstWindow();
console.log("window ready");
await win.waitForLoadState("domcontentloaded");

await check("loads from the private app:// origin", async () => {
  assert.match(win.url(), /^app:\/\/bundle\//);
  assert.equal(await win.title(), "Security Hub");
});

await check("page has no Node.js access", async () => {
  const leaked = await win.evaluate(() => [typeof require, typeof process, typeof module, typeof Buffer]);
  assert.deepEqual(leaked, ["undefined", "undefined", "undefined", "undefined"]);
});

await check("only the fixed hub API is exposed", async () => {
  const keys = await win.evaluate(() => Object.keys(window.hub).sort());
  assert.deepEqual(keys, ["appInfo", "cancelJob", "getJob", "installUpdate", "listJobs", "onUpdateStatus", "submitJob"]);
});

await check("CSP blocks network requests from the page", async () => {
  const outcome = await win.evaluate(() =>
    fetch("https://example.com").then(() => "allowed", () => "blocked"),
  );
  assert.equal(outcome, "blocked");
});

await check("CSP blocks inline script injection", async () => {
  const ran = await win.evaluate(() => {
    window.__pwned = false;
    const s = document.createElement("script");
    s.textContent = "window.__pwned = true";
    document.body.appendChild(s);
    return window.__pwned;
  });
  assert.equal(ran, false);
});

await check("app:// protocol blocks path traversal", async () => {
  const statuses = await app.evaluate(async ({ net }) => {
    const urls = [
      "app://bundle/%2e%2e/%2e%2e/package.json",
      "app://bundle/..%2f..%2fpackage.json",
      "app://bundle/%2e%2e%2f%2e%2e%2fmain/index.js",
      "app://other/index.html",
    ];
    return Promise.all(urls.map((u) => net.fetch(u).then((r) => r.status, () => 0)));
  });
  for (const s of statuses) assert.notEqual(s, 200, `got ${statuses}`);
});

await check("security settings of the window", async () => {
  const prefs = await app.evaluate(({ BrowserWindow }) => {
    const p = BrowserWindow.getAllWindows()[0].webContents.getLastWebPreferences();
    return { contextIsolation: p.contextIsolation, nodeIntegration: p.nodeIntegration, sandbox: p.sandbox, webviewTag: p.webviewTag };
  });
  assert.deepEqual(prefs, { contextIsolation: true, nodeIntegration: false, sandbox: true, webviewTag: false });
});

await check("rejects targets outside the allowlist", async () => {
  await win.fill("#field-target", "8.8.8.8");
  await win.click("button[type=submit]");
  await win.getByText("outside the allowed networks").waitFor({ timeout: 5000 });
});

await check("runs a scan through the UI and finds the open port", async () => {
  await win.fill("#field-target", "127.0.0.1");
  await win.fill("#field-ports", `${port - 2}-${port + 2}`);
  await win.click("button[type=submit]");
  await win.getByText("succeeded").waitFor({ timeout: 15000 });
  await win.getByText("SSH-2.0-E2E-Test").waitFor();
  mkdirSync("tests/e2e/screenshots", { recursive: true });
  await win.screenshot({ path: "tests/e2e/screenshots/scan.png" });
});

await check("main process does not leak memory or sockets over 30 scans", async () => {
  const sample = () =>
    app.evaluate(() => ({
      heap: process.memoryUsage().heapUsed,
      sockets: process.getActiveResourcesInfo().filter((r) => r === "TCPSocketWrap").length,
    }));
  const runScans = (n) =>
    win.evaluate(async ({ n, port }) => {
      for (let i = 0; i < n; i++) {
        const res = await window.hub.submitJob("port-scanner", { target: "127.0.0.1", ports: `${port - 50}-${port + 50}` });
        if (!res.ok) throw new Error(res.error);
        for (;;) {
          const job = await window.hub.getJob(res.data.id);
          if (job.ok && job.data.status !== "queued" && job.data.status !== "running") break;
          await new Promise((r) => setTimeout(r, 20));
        }
      }
    }, { n, port });
  await runScans(5); // warm-up
  const before = await sample();
  await runScans(30);
  await new Promise((r) => setTimeout(r, 500));
  const after = await sample();
  assert.ok(after.sockets <= before.sockets, `sockets ${before.sockets} -> ${after.sockets}`);
  assert.ok(after.heap - before.heap < 10_000_000, `heap grew ${(after.heap - before.heap) / 1e6} MB`);
});

// Last: Playwright waits forever on the blocked navigation afterwards.
await check("navigation away from the app is blocked", async () => {
  const before = win.url();
  await win.evaluate(() => {
    window.location.href = "https://example.com";
  });
  await win.waitForTimeout(500);
  assert.equal(win.url(), before);
});

await check("window.open is blocked", async () => {
  await win.evaluate(() => window.open("about:blank"));
  await win.waitForTimeout(300);
  assert.equal(app.windows().length, 1);
});

await app.close();
server.close();

for (const [status, name, detail] of results) console.log(`${status}  ${name}${detail ? `\n      ${detail}` : ""}`);
const failed = results.filter((r) => r[0] === "FAIL").length;
console.log(`\n${results.length - failed}/${results.length} passed`);
process.exit(failed ? 1 : 0);
