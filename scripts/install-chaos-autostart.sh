#!/usr/bin/env bash
# install-chaos-autostart.sh — Zero-Drop Workstation Autostart Wrapper for ChaosTerminal.
# Stages chaos-terminal-daemon.jar into a persistent user binary directory via install_autostart.py
# and defaults to `--mode internet-tunnel` (cellular 4G+/5G Cloudflare Tunnel + rendezvous beacon)
# whenever `--mode` is not explicitly supplied by the caller.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ -f "$SCRIPT_DIR/install_autostart.py" ]; then
  INSTALL_PY="$SCRIPT_DIR/install_autostart.py"
elif [ -f "$SCRIPT_DIR/scripts/install_autostart.py" ]; then
  INSTALL_PY="$SCRIPT_DIR/scripts/install_autostart.py"
else
  echo "[install-chaos-autostart] ERROR: Could not locate install_autostart.py alongside $SCRIPT_DIR" >&2
  return 2 2>/dev/null || exit 2
fi

PYTHON_BIN=""
for _cand in "${CHAOSTERM_PYTHON_BIN:-}" python3 python; do
  if [ -n "$_cand" ] && (command -v "$_cand" >/dev/null 2>&1 || [ -x "$_cand" ]); then
    if "$_cand" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >/dev/null 2>&1; then
      PYTHON_BIN="$_cand"
      break
    fi
  fi
done

if [ -z "$PYTHON_BIN" ]; then
  echo "[install-chaos-autostart] ERROR: Python 3.10+ (python3 or python) is required on PATH." >&2
  return 2 2>/dev/null || exit 2
fi

to_python_path() {
  local raw_path="$1"
  if command -v cygpath >/dev/null 2>&1; then
    case "$(uname -s 2>/dev/null || echo unknown)" in
      MINGW*|MSYS*|CYGWIN*)
        cygpath -w "$raw_path"
        return
        ;;
    esac
  fi
  printf '%s\n' "$raw_path"
}

INSTALL_PY_HOST="$(to_python_path "$INSTALL_PY")"

if [ "$#" -gt 0 ]; then
  case "$1" in
    uninstall|status|-h|--help)
      "$PYTHON_BIN" "$INSTALL_PY_HOST" "$@"
      _rc=$?
      return "$_rc" 2>/dev/null || exit "$_rc"
      ;;
    install)
      shift
      ;;
  esac
fi

DAEMON_JAR="$SCRIPT_DIR/chaos-terminal-daemon.jar"
if [ ! -f "$DAEMON_JAR" ]; then
  if [ -f "$SCRIPT_DIR/../chaos-terminal-daemon.jar" ]; then
    DAEMON_JAR="$(cd "$SCRIPT_DIR/.." && pwd)/chaos-terminal-daemon.jar"
  elif [ -f "$SCRIPT_DIR/../chaos-server/target/chaos-terminal-daemon.jar" ]; then
    DAEMON_JAR="$(cd "$SCRIPT_DIR/.." && pwd)/chaos-server/target/chaos-terminal-daemon.jar"
  fi
fi

has_jar=0
has_mode=0
for arg in "$@"; do
  case "$arg" in
    --daemon-jar|--daemon-jar=*|--jar|--jar=*)
      has_jar=1
      ;;
    --mode|--mode=*)
      has_mode=1
      ;;
  esac
done

cmd_args=("install")
if [ "$has_jar" -eq 0 ]; then
  cmd_args+=("--daemon-jar" "$(to_python_path "$DAEMON_JAR")")
fi
if [ "$has_mode" -eq 0 ]; then
  cmd_args+=("--mode" "internet-tunnel")
fi
cmd_args+=("$@")

"$PYTHON_BIN" "$INSTALL_PY_HOST" "${cmd_args[@]}"
_rc=$?
return "$_rc" 2>/dev/null || exit "$_rc"
