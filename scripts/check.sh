#!/usr/bin/env bash
# Runs every quality and security gate. Usage: ./scripts/check.sh
set -euo pipefail
cd "$(dirname "$0")/.."
MANIFEST=src-tauri/Cargo.toml

step() { printf '\n== %s ==\n' "$1"; }

step "Type check";            npm run typecheck
step "Lint (TypeScript)";     npm run lint
step "Format (Rust)";         cargo fmt --manifest-path "$MANIFEST" --check
step "Lint (Rust, Clippy)";   cargo clippy --manifest-path "$MANIFEST" --all-targets -- -D warnings
step "Tests (incl. leaks)";   npm test
step "Dead code (knip)";      npx --yes knip --no-progress
step "Audit (npm)";           npm audit --audit-level=moderate
if command -v cargo-audit >/dev/null; then
  step "Audit (Rust)";        cargo audit --file src-tauri/Cargo.lock
else
  echo "(cargo-audit not installed: cargo install cargo-audit --locked)"
fi
if command -v semgrep >/dev/null; then
  step "Semgrep";             semgrep scan --config p/typescript --config p/react --config p/rust --config p/secrets --metrics=off --error --exclude node_modules --exclude dist --exclude target src src-tauri/src
else
  echo "(semgrep not installed: pip install semgrep)"
fi
echo; echo "All checks passed."
