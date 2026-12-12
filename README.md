# Security Hub

A small desktop app of networking and cybersecurity tools, built while
learning security. Download it, install it, and update it with one click.

> **Use responsibly.** Only scan networks you own or have written permission
> to test. By default the app refuses any target outside private lab ranges
> (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).

## Download

Get the latest installer from the
[Releases page](https://github.com/Ben-Worrall/Security-Hub/releases/latest):

| OS | File |
|---|---|
| Windows | `Security.Hub_x.y.z_x64-setup.exe` |
| macOS (Apple silicon / Intel) | `Security.Hub_x.y.z_aarch64.dmg` / `_x64.dmg` |
| Linux | `.AppImage` (auto-updates) or `.deb` |

The app checks for updates when it starts. When one is available, an
**Update** button appears in the sidebar.

## Tools

| Tool | Status | What it does |
|---|---|---|
| Port Scanner | Done | Concurrent TCP connect scan, banner grabbing, service detection |
| PCAP Analyzer | Planned | Protocol breakdown, top talkers, timeline from capture files |
| Lightweight IDS | Planned | Rule-based detection of scans, spoofing, floods, tunnelling (MITRE ATT&CK mapped) |
| Vulnerability Scanner | Planned | Match discovered services to CVEs, ranked report |
| Phishing Email Analyzer | Planned | SPF/DKIM/DMARC checks, header tracing, URL reputation |

## Why it is small

Built with [Tauri](https://tauri.app): the interface uses the web view that
is already part of the operating system (WebView2 on Windows, WebKit on
macOS and Linux) instead of bundling a browser. The backend is Rust.

## Architecture

```
┌────────────────────────── Security Hub ──────────────────────────┐
│  Interface (React, system web view, strict CSP)                   │
│      │  invoke("submit_job" | "get_job" | ...)                    │
│      ▼                                                            │
│  Rust backend                                                     │
│      ├─ commands.rs  validates every input (serde, deny unknown)  │
│      ├─ jobs.rs      bounded queue, timeouts, cancellation        │
│      ├─ scanner.rs   async TCP connect scan (tokio)               │
│      ├─ net.rs       target allowlist, CIDR and port parsing      │
│      └─ updater      signed updates from GitHub Releases          │
└───────────────────────────────────────────────────────────────────┘
```

No web server and no open ports: the interface talks to Rust only through
Tauri's IPC.

## Security design

| Risk | Control |
|---|---|
| Scanning networks you don't own | Target allowlist (private ranges by default); IPv4/CIDR only, no hostnames (blocks DNS rebinding); host and probe limits per job |
| Hostile data (e.g. service banners) running as code | Banners reduced to printable ASCII and length-capped; React escapes output; CSP allows only bundled scripts and no network access from the page |
| Malformed or malicious input | All validation in Rust; unknown fields rejected; strict IPv4 parsing (no leading-zero tricks) |
| Interface compromise reaching the OS | Only five app commands plus the updater are exposed; minimal capability permissions; prototype freezing |
| Malicious or tampered updates | Updates must carry a valid signature from the project's private key (minisign); downloaded over HTTPS from this repo's releases |
| Resource exhaustion / leaks | Bounded job store with TTL, capped concurrency, per-job timeout, result size cap; sockets closed on drop; socket leak test |
| Supply chain | Lockfiles, `cargo audit` and `npm audit` in CI, GitHub Actions pinned to commit SHAs |

## Development

Requires Node.js 22 and Rust (stable). On Linux, also the WebKitGTK
libraries listed in `.github/workflows/ci.yml`.

```bash
npm install
```

```bash
npm run dev
```

Run all checks:

```bash
./scripts/check.sh
```

## Releasing an update

One-time setup:

1. Generate the update signing key **on your own computer** (keep the private key safe; if it is lost, existing installs can no longer be updated):

```bash
npx tauri signer generate -w ~/.tauri/security-hub.key
```

2. In the GitHub repo, go to Settings → Secrets and variables → Actions and add `TAURI_SIGNING_PRIVATE_KEY` (the contents of the `.key` file) and `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`.
3. Put the contents of the `.key.pub` file into `plugins.updater.pubkey` in `src-tauri/tauri.conf.json`.

Each release:

1. Bump `version` in `src-tauri/tauri.conf.json` and `package.json` (e.g. `0.2.0`) and commit.
2. Tag and push:

```bash
git tag v0.2.0
```

```bash
git push origin main --tags
```

GitHub Actions builds the installers, signs the update files and publishes
them. Installed apps show **Update** the next time they start.

**Code signing (optional):** unsigned installers show a warning on first
install (Windows SmartScreen, macOS Gatekeeper). Updates still work, because
they are verified with the signing key above.

## Settings

Optional `settings.json` in the app's config folder (path shown on the About
page). Unknown keys or out-of-range values are rejected and the safe defaults
are used.

```json
{
  "allowedTargets": "192.168.56.0/24,10.10.0.0/16",
  "maxProbesPerJob": 20000,
  "jobTimeoutSeconds": 300
}
```
