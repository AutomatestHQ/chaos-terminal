#!/usr/bin/env bash
# Cross-OS POSIX wrapper (Linux / macOS / WSL2) for Chaos Terminal companion + signed APK / xtool iOS IPA setup (#337).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALLER_PY="${SCRIPT_DIR}/install_and_sign.py"

if [ ! -f "$INSTALLER_PY" ]; then
  echo "[install-companion-and-mobile] ERROR: Missing ${INSTALLER_PY}" >&2
  exit 2
fi

PYTHON_BIN=""
for cand in "${CHAOSTERM_PYTHON_BIN:-}" python3 python; do
  if [ -n "$cand" ] && (command -v "$cand" >/dev/null 2>&1 || { [ -f "$cand" ] && [ -x "$cand" ]; }); then
    if "$cand" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >/dev/null 2>&1; then
      PYTHON_BIN="$cand"
      break
    fi
  fi
done

if [ -z "$PYTHON_BIN" ]; then
  echo "[install-companion-and-mobile] ERROR: Python 3.10+ is required on PATH." >&2
  exit 2
fi

exec "$PYTHON_BIN" "$INSTALLER_PY" "$@"
