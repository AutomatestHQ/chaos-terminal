#!/usr/bin/env bash
# install-chaos-autostart.sh — Zero-Drop Workstation Autostart Wrapper for Chaos Terminal.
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
  exit 2
fi

if command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1; then
  PYTHON_BIN="python"
else
  echo "[install-chaos-autostart] ERROR: Python 3.10+ (python3) is required on PATH." >&2
  exit 2
fi

if [ "$#" -gt 0 ]; then
  case "$1" in
    uninstall|status|-h|--help)
      exec "$PYTHON_BIN" "$INSTALL_PY" "$@"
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
  cmd_args+=("--daemon-jar" "$DAEMON_JAR")
fi
if [ "$has_mode" -eq 0 ]; then
  cmd_args+=("--mode" "internet-tunnel")
fi
cmd_args+=("$@")

exec "$PYTHON_BIN" "$INSTALL_PY" "${cmd_args[@]}"
