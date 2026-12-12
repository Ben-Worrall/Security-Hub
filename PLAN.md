# Security Hub: Project Plan

A small downloadable desktop app (Tauri: Rust backend + React interface)
that bundles networking and cybersecurity tools, with one-click signed
updates from GitHub Releases.

## Decisions

| Question | Decision | Why |
|---|---|---|
| Web app or desktop app? | **Desktop** | Browsers cannot open raw TCP connections, so a real scanner can't run in a browser tab. A desktop app needs no server, so there is no login, CSRF or exposed API to secure |
| Electron, Tauri or Python? | **Tauri (Rust + React)** | Must be lightweight: Tauri uses the OS web view instead of bundling Chromium (installers ~5–15 MB vs ~130 MB for Electron). Its updater requires signed updates. Python desktop packaging has no standard updater and often triggers antivirus false positives |
| Framework | **Vite + React** | Next.js is a server framework; a desktop app has no server |
| Distribution | **GitHub Releases** | Free hosting for installers; the Tauri updater reads `latest.json` from the latest release |

## Phases

| Phase | Deliverable | Status |
|---|---|---|
| 1 | App shell: Tauri window, Rust commands, job manager, signed updater, CI/release workflows | Done |
| 2 | Tool 1: port scanner | Done |
| 3 | Security and quality pass (see below) | Done for phases 1–2 |
| 4 | Create GitHub repo, signing key, first release (v0.1.0) | Next: needs you (see README) |
| 5 | Tool 2: PCAP analyzer (file import, protocol breakdown) | Planned |
| 6 | Tool 3: IDS, runs detections on PCAP analyzer output | Planned |
| 7 | Tool 4: vulnerability scanner + report, chained from the port scanner | Planned |
| 8 | Tool 5: phishing email analyzer | Planned |
| 9 | Saved scan history and diffs (local, encrypted), settings page | Planned |
| 10 | Code signing certificates (Windows, macOS) | Optional |

## Quality and security gates (every phase)

`./scripts/check.sh` runs all of these; CI runs the core set on every push.

1. Type check (`tsc`, strict) and lint (ESLint, no eval); `cargo fmt` and Clippy with warnings as errors
2. Rust unit tests, including input-validation abuse cases and a socket leak test
3. Dead code and unused dependencies (knip; Rust compiler warnings)
4. Dependency audits (`npm audit`, `cargo audit`)
5. Static security analysis: Semgrep (TypeScript, React, Rust, secrets rule sets)
6. Secrets scan (detect-secrets)
7. Release build launched and checked; installer sizes recorded
