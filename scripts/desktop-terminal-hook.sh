#!/usr/bin/env bash
# Auto-mirror interactive desktop terminal windows/tabs to Chaos Terminal.
# Uses safe `if tmux new-session ...; then exit 0; fi` fallback (NEVER bare `exec tmux`)
# so any non-zero tmux startup failure drops cleanly into interactive bash instead of
# crashing the host terminal emulator (ADV2-03.1, RETRO-CARBON-16).
_chaosterm_managed_pty=0
if [ -n "${CHAOSTERM_MANAGED_PTY:-}" ] || [ -n "${CHAOS_TERM_SESSION_ID:-}" ]; then
  _chaosterm_managed_pty=1
else
  for _chaosterm_var in $(compgen -v 2>/dev/null); do
    case "$_chaosterm_var" in
      *_MANAGED_PTY)
        if [ -n "${!_chaosterm_var:-}" ]; then
          _chaosterm_managed_pty=1
          break
        fi
        ;;
    esac
  done
  unset _chaosterm_var
fi

if [[ $- == *i* ]] \
   && [ "$_chaosterm_managed_pty" -eq 0 ] \
   && [ -z "${TMUX:-}" ] \
   && [ -z "${STY:-}" ] \
   && [ -z "${ZELLIJ:-}" ] \
   && [ -z "${ASCIINEMA_REC:-}" ] \
   && [ -z "${VIMRUNTIME:-}" ] \
   && [ -z "${NVIM:-}" ] \
   && [ -z "${CHAOSTERM_MANAGED_PTY:-}" ] \
   && [ -z "${CHAOS_TERM_SESSION_ID:-}" ] \
   && [ -z "${CHAOSTERM_HOOK_ACTIVE:-}" ] \
   && [ -z "${SSH_CONNECTION:-}" ] \
   && [ -z "${VSCODE_INJECTION:-}" ] \
   && [ -z "${CURSOR_TRACE_ID:-}" ] \
   && [ -z "${TERMINAL_EMULATOR:-}" ] \
   && [ "${TERM_PROGRAM:-}" != "vscode" ] \
   && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; } \
   && command -v tmux >/dev/null 2>&1; then
  unset _chaosterm_managed_pty
  export CHAOSTERM_HOOK_ACTIVE=1
  if ! printf -v _chaosterm_hms '%(%H%M%S)T' -1 2>/dev/null; then
    _chaosterm_hms="$(date +%H%M%S 2>/dev/null || echo 000000)"
  fi
  if tmux new-session -s "chaos-desk-${_chaosterm_hms}-$$-${RANDOM:-0}"; then
    exit 0
  fi
  unset _chaosterm_hms
  unset CHAOSTERM_HOOK_ACTIVE
else
  unset _chaosterm_managed_pty
fi
