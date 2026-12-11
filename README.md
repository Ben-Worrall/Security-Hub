# Security Hub

A desktop toolkit of networking and cybersecurity tools, built while learning
security. Download it, install it, and it keeps itself up to date.

> **Use responsibly.** Only scan networks you own or have written permission
> to test. By default the app refuses any target outside private lab ranges
> (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).

## Download

Get the latest installer from the
[Releases page](https://github.com/Ben-Worrall/security-hub/releases/latest):

| OS | File |
|---|---|
| Windows | `Security-Hub-Setup-x.y.z.exe` |
| macOS | `Security-Hub-x.y.z.dmg` |
| Linux | `Security-Hub-x.y.z.AppImage` |

Installed copies check for updates every 6 hours and offer to restart when one is ready.

## Tools

| Tool | Status | What it does |
|---|---|---|
| Port Scanner | Done | Multi-threaded TCP connect scan, banner grabbing, service detection |
| PCAP Analyzer | Planned | Protocol breakdown, top talkers, timeline from capture files |
| Lightweight IDS | Planned | Rule-based detection of scans, spoofing, floods, tunnelling (MITRE ATT&CK mapped) |
| Vulnerability Scanner | Planned | Match discovered services to CVEs, ranked report |
| Phishing Email Analyzer | Planned | SPF/DKIM/DMARC checks, header tracing, URL reputation |

## Architecture

```
┌──────────────────────── Electron app ────────────────────────┐
│  Window (React, sandboxed, no Node.js)                        │
│      │  window.hub.* — a fixed, small API (preload)           │
│      ▼                                                        │
│  Main process (Node.js)                                       │
│      ├─ IPC handlers: check sender, validate every input      │
│      ├─ Job manager: bounded queue, timeouts, cancellation    │
│      ├─ Tools: port scanner (node:net TCP connect)            │
│      └─ Auto-updater: GitHub Releases, SHA-512 verified       │
└───────────────────────────────────────────────────────────────┘
```

There is no web server and no open port: the window talks to the main
process only through Electron IPC.

## Security design

| Risk | Control |
|---|---|
| Scanning networks you don't own | Target allowlist (private ranges by default); IPv4/CIDR only, no hostnames (blocks DNS rebinding); host and probe limits per job |
| Malicious content (e.g. hostile service banners) reaching code execution | Banners reduced to printable ASCII and length-capped; React escapes output; strict CSP (`script-src 'self'`, `connect-src 'none'`) |
| Window compromise escalating to the OS | `contextIsolation`, `sandbox`, no `nodeIntegration`, fixed preload API, IPC sender checks |
| Loading or navigating to untrusted content | UI served from a private `app://` protocol with path-traversal checks; navigation, new windows, webviews and permissions all denied; external links limited to github.com |
| Tampering with the installed app | Electron fuses: no `RunAsNode`, no `NODE_OPTIONS`, no inspector flags, asar integrity validation, only load app from asar |
| Malicious updates | Updates only from this repo's GitHub Releases over HTTPS, SHA-512 checked by electron-updater; no downgrades or prereleases |
| Resource exhaustion / leaks | Bounded job store with TTL, capped concurrency, per-job timeout, result size cap; sockets always destroyed; leak tests in CI |
| Supply chain | Exact dependency versions, lockfile, GitHub Actions pinned to commit SHAs, `npm audit` in CI |

## Development

Requires Node.js 22.

```bash
npm install
```

```bash
npm run dev
```

Run every check (types, lint, tests, leak tests, dead code, audits, Electron
security scan, Semgrep if installed, end-to-end):

```bash
./scripts/check.sh
```

## Releasing an update

1. Bump `version` in `package.json` (e.g. `0.2.0`) and commit.
2. Tag and push:

```bash
git tag v0.2.0
```

```bash
git push origin main --tags
```

GitHub Actions builds Windows, macOS and Linux installers and publishes them
to Releases. Installed apps update automatically.

**Code signing (optional, recommended):** without a certificate, Windows
shows a SmartScreen warning on first install, and macOS needs a signed app
for auto-updates. Add `CSC_LINK` and `CSC_KEY_PASSWORD` as repository secrets
when you have certificates.

## Settings

Optional `settings.json` in the app's data folder (path shown on the About
page). Unknown keys or out-of-range values are rejected and the safe
defaults are used.

```json
{
  "allowedTargets": "192.168.56.0/24,10.10.0.0/16",
  "maxProbesPerJob": 20000,
  "jobTimeoutSeconds": 300
}
```
