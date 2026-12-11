#!/usr/bin/env bash
# Runs every quality and security gate. Usage: ./scripts/check.sh
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n== %s ==\n' "$1"; }

step "Type check";              npm run typecheck
step "Lint";                    npm run lint
step "Unit + leak tests";       npm test
step "Dead code (knip)";        npx --yes knip --no-progress
step "Shipped dependency audit"; npm audit --omit=dev --audit-level=moderate
step "Build";                   npm run build
step "Electron security scan";  npx --yes @doyensec/electronegativity -i src -e "$(node -p "require('electron/package.json').version")"
if command -v semgrep >/dev/null; then
  step "Semgrep";               semgrep scan --config p/typescript --config p/react --config p/nodejs --config p/secrets --config p/owasp-top-ten --metrics=off --error --exclude node_modules --exclude out src tests
else
  echo "(semgrep not installed: pip install semgrep)"
fi
step "End-to-end"
if command -v xvfb-run >/dev/null; then xvfb-run -a npm run e2e; else npm run e2e; fi
echo; echo "All checks passed."
