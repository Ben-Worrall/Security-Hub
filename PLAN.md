# Security Hub: Project Plan

A downloadable desktop app (Electron + React + TypeScript) that bundles
networking and cybersecurity tools, with automatic updates from GitHub
Releases.

## Decisions

| Question | Decision | Why |
|---|---|---|
| Web app or desktop app? | **Desktop** | Browsers cannot open raw TCP connections, so a real scanner can't run in a browser tab. A desktop app needs no server, so there is no login, CSRF or exposed API to secure |
| Electron or Python? | **Electron (TypeScript)** | Mature auto-updates via GitHub Releases; one language for UI and tools; Python desktop packaging (PyInstaller) has no standard updater and often triggers antivirus false positives for security tools. Python can still feature on the CV as separate CLI tool repos |
| Framework | **Vite + React** | Next.js is a server framework; a desktop app has no server |
| Distribution | **GitHub Releases** | Free hosting for installers; electron-updater reads `latest*.yml` from there |

## Phases

| Phase | Deliverable | Status |
|---|---|---|
| 1 | App shell: secure window, IPC, job manager, auto-updater, packaging, CI/release workflows | Done |
| 2 | Tool 1: port scanner | Done |
| 3 | Security and quality pass (see below) | Done for phases 1–2 |
| 4 | Create GitHub repo, first release (v0.1.0) | Next: needs your go-ahead |
| 5 | Tool 2: PCAP analyzer (file import, protocol breakdown) | Planned |
| 6 | Tool 3: IDS, runs detections on PCAP analyzer output | Planned |
| 7 | Tool 4: vulnerability scanner + report, chained from the port scanner | Planned |
| 8 | Tool 5: phishing email analyzer | Planned |
| 9 | Saved scan history and diffs (local, encrypted), settings page, app icon | Planned |
| 10 | Code signing certificates (Windows, macOS) | Optional |

## Quality and security gates (every phase)

`./scripts/check.sh` runs all of these; CI runs the core set on every push.

1. Type check (`tsc`, strict, `noUncheckedIndexedAccess`) and lint (ESLint, no eval)
2. Unit tests (Vitest), including input-validation abuse cases
3. Leak tests: sockets/timers and heap stay flat across repeated scans (unit) and across 30 scans in the running app (e2e)
4. Dead code and unused dependencies (knip)
5. Dependency audit (`npm audit`; shipped dependencies must have zero findings)
6. Static security analysis: Semgrep (TypeScript, React, Node.js, OWASP Top 10, secrets rule sets)
7. Electron security scan (Electronegativity)
8. Secrets scan (detect-secrets)
9. End-to-end tests against the real app with the sandbox on: CSP, path traversal, navigation, pop-ups, Node isolation, window settings, a full scan
10. Packaged binary check: fuses set as configured; package contains only built code and runtime dependencies
