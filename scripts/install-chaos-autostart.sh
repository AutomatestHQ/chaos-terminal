#!/usr/bin/env bash
# install-chaos-autostart.sh — Zero-Drop Workstation Autostart Wrapper for ChaosTerminal.
# Stages chaos-terminal-daemon.jar into a persistent user binary directory via install_autostart.py
# and defaults to `--mode internet-tunnel` (cellular 4G+/5G Cloudflare Tunnel + rendezvous beacon)
# whenever `--mode` is not explicitly supplied by the caller.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  set -euo pipefail
fi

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

explicit_action=""
skip_next=0
has_jar=0
has_mode=0
for arg in "$@"; do
  if [ "$skip_next" -eq 1 ]; then
    skip_next=0
    continue
  fi
  case "$arg" in
    --os|--daemon-jar|--jar|--java-bin|--config|--daemon-props|--cloudflared-token-file|--port|--mode|--home-dir)
      case "$arg" in
        --daemon-jar|--jar) has_jar=1 ;;
        --mode) has_mode=1 ;;
      esac
      skip_next=1
      ;;
    --daemon-jar=*|--jar=*)
      has_jar=1
      ;;
    --mode=*)
      has_mode=1
      ;;
    --print-install-paths|--print-paths)
      explicit_action="print-paths"
      ;;
    install|uninstall|status|-h|--help)
      explicit_action="$arg"
      ;;
  esac
done

case "$explicit_action" in
  uninstall|status|print-paths|-h|--help)
    "$PYTHON_BIN" "$INSTALL_PY_HOST" "$@"
    _rc=$?
    return "$_rc" 2>/dev/null || exit "$_rc"
    ;;
esac

DAEMON_JAR=""
for _jar_cand in \
  "$SCRIPT_DIR/chaos-terminal-daemon.jar" \
  "$SCRIPT_DIR/../chaos-terminal-daemon.jar" \
  "$SCRIPT_DIR/../chaos-server/target/chaos-terminal-daemon.jar"; do
  if [ -f "$_jar_cand" ]; then
    DAEMON_JAR="$(cd "$(dirname "$_jar_cand")" && pwd)/$(basename "$_jar_cand")"
    break
  fi
done

cmd_args=()
if [ -z "$explicit_action" ]; then
  cmd_args+=("install")
fi
if [ "$has_jar" -eq 0 ] && [ -n "$DAEMON_JAR" ]; then
  cmd_args+=("--daemon-jar" "$(to_python_path "$DAEMON_JAR")")
fi
if [ "$has_mode" -eq 0 ]; then
  cmd_args+=("--mode" "internet-tunnel")
fi
cmd_args+=("$@")

"$PYTHON_BIN" "$INSTALL_PY_HOST" "${cmd_args[@]}"
_rc=$?
return "$_rc" 2>/dev/null || exit "$_rc"
