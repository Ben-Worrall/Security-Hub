# Security Hub

A small desktop app of networking and cybersecurity tools, built while
learning security. Download it, install it, and update it with one click.

> **Use responsibly.** Only scan networks you own or have written permission
> to test. By default the app refuses any target outside private lab ranges
> (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`). Public
> addresses and hostnames (including DynDNS names) can be scanned only after
> ticking "I own this target or have permission to scan it".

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

| Tool | What it does |
|---|---|
| Port Scanner | Concurrent TCP connect scan, banner grabbing, service detection |
| Vulnerability Scanner | Port scan, then known-vulnerable versions (e.g. vsftpd 2.3.4, Apache 2.4.49, regreSSHion), anonymous FTP, Redis/VNC without a password, exposed `.git`, directory listing, missing security headers. Saves an HTML or Markdown report |
| PCAP Analyzer | Reads pcap and pcapng: protocols, top talkers, conversations, service ports, DNS lookups, TLS server names (SNI), HTTP requests |
| Intrusion Detector | Rules over a capture: port scans, ping sweeps, SYN floods, ARP spoofing, cleartext logins (FTP, POP3, IMAP, HTTP Basic, Telnet; passwords always hidden), DNS tunnelling, backdoor ports |
| Phishing Analyzer | Reads a raw email or `.eml`: SPF/DKIM/DMARC results, From/Reply-To mismatches, spoofed display names, brand impersonation, disguised and lookalike links, risky attachments (double extensions, right-to-left tricks), pressure wording. Gives a 0–100 score |

Everything runs on your computer. Capture files and emails are never uploaded,
and links or attachments in emails are inspected, never opened.

**History and comparison.** Finished runs are saved on your computer (last
200) and can be reopened, exported or deleted. Tick two port scans or two
vulnerability scans to see what changed: newly open ports, closed ports,
changed service versions, and new or fixed findings.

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
│      ├─ vuln.rs      service checks on scan results               │
│      ├─ pcap.rs      pcap/pcapng reader and packet decoder        │
│      ├─ pcap_analyzer.rs / ids.rs   traffic summary, detections   │
│      ├─ email.rs     MIME parser and phishing checks              │
│      ├─ report.rs    escaped HTML/Markdown reports                │
│      ├─ net.rs       target rules, hostname and port parsing      │
│      └─ updater      signed updates from GitHub Releases          │
└───────────────────────────────────────────────────────────────────┘
```

No web server and no open ports: the interface talks to Rust only through
Tauri's IPC.

## Security design

| Risk | Control |
|---|---|
| Scanning networks you don't own | Target allowlist (private ranges by default); public targets only after an explicit "I have permission" confirmation, which is recorded with the time in results and reports; multicast, broadcast and reserved ranges always refused; host and probe limits per job |
| Public scans looking like an attack | Public targets are scanned politely: at most 32 parallel connections and 100 new connections per second |
| Hostname tricks (DNS rebinding) | A hostname is resolved once (5 s timeout, at most 4 lookups at a time), the address is checked like a typed IP, and the scan uses that address only; results show both name and address |
| Hostile data (e.g. service banners) running as code | Banners reduced to printable ASCII and length-capped; React escapes output; CSP allows only bundled scripts and no network access from the page |
| Malformed or malicious input | All validation in Rust; unknown fields rejected; strict IPv4 parsing (no leading-zero tricks) |
| Hostile capture files and emails | Hand-written parsers with every read bounds-checked (no panics: fuzz-style tests mutate thousands of inputs); size limits (25 MB captures, 10 MB emails); capped tables, MIME depth and part counts |
| File access from the interface | Files are sent as bytes; the backend never opens a path from the interface. Reports are built in Rust from stored results and written to Downloads under a generated name that never overwrites |
| Reports as an attack vector | Every value is escaped; HTML reports carry `default-src 'none'`, so they cannot run scripts |
| Active checks going too far | Only run against hosts the checked scan reached; read-only probes (banner, `PING`, anonymous login, `GET /`), no exploit payloads; can be switched off |
| Saved history | Stored only in the app's data folder; written atomically (temp file + rename); read back as untrusted (size caps, ids checked so a tampered index can't point at other files, unknown fields rejected); capped at 200 entries; delete one or clear all; can be switched off with `"saveHistory": false` |
| Interface compromise reaching the OS | Only eleven app commands plus the updater are exposed; minimal capability permissions; prototype freezing |
| Malicious or tampered updates | Updates must carry a valid signature from the project's private key (minisign); downloaded over HTTPS from this repo's releases |
| Resource exhaustion / leaks | Bounded job store with TTL, capped concurrency, per-job timeout, result size cap; sockets closed on drop; socket leak test |
| Supply chain | Lockfiles; in CI: `cargo-deny` (known vulnerabilities, crates.io only, permissive licenses), `npm audit`, CodeQL code scanning (Rust, TypeScript, workflows); Dependabot update PRs; GitHub Actions pinned to commit SHAs |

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
  "jobTimeoutSeconds": 300,
  "saveHistory": true
}
```
