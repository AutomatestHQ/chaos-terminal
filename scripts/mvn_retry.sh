#!/usr/bin/env bash
set -euo pipefail

if [[ $# -eq 0 ]]; then
  echo "ERROR: mvn_retry.sh requires at least one Maven argument." >&2
  exit 2
fi

max_attempts="${CHAOSTERM_MVN_MAX_ATTEMPTS:-3}"
if [[ ! "$max_attempts" =~ ^[0-9]{1,2}$ ]] || (( 10#$max_attempts < 1 || 10#$max_attempts > 10 )); then
  echo "ERROR: Invalid CHAOSTERM_MVN_MAX_ATTEMPTS='${max_attempts}'. Expected integer in 1..10." >&2
  exit 2
fi
max_attempts=$((10#$max_attempts))

backoff="${CHAOSTERM_MVN_RETRY_BACKOFF_SEC:-10}"
if [[ ! "$backoff" =~ ^[0-9]{1,3}$ ]] || (( 10#$backoff < 0 || 10#$backoff > 120 )); then
  echo "ERROR: Invalid CHAOSTERM_MVN_RETRY_BACKOFF_SEC='${backoff}'. Expected integer in 0..120." >&2
  exit 2
fi
backoff=$((10#$backoff))

readonly transient_pattern='^(\[ERROR\]|Caused by:).*(Could not transfer (artifact|metadata)|Failed to read artifact descriptor|Could not resolve dependencies|Plugin [^ ]+ or one of its dependencies could not be resolved|Non-resolvable parent POM).*(status code: (429|50[234])|Too Many Requests|Connection reset|Read timed out|Connect timed out|Remote host terminated the handshake)'
readonly mvn_cmd=(
  mvn
  -Daether.connector.http.retryHandler.count=3
  -Daether.connector.http.connectionMaxTtl=60
  "$@"
)

log_file=""
cleanup() {
  if [[ -n "$log_file" ]]; then
    rm -f -- "$log_file"
    log_file=""
  fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

attempt=1
while true; do
  tmp_dir="${TMPDIR:-/tmp}"
  log_file="$(mktemp "${tmp_dir%/}/mvn-retry.XXXXXX")"
  set +e
  "${mvn_cmd[@]}" 2>&1 | tee "$log_file"
  pipe_status=("${PIPESTATUS[@]}")
  set -e

  mvn_rc="${pipe_status[0]}"
  tee_rc="${pipe_status[1]:-0}"
  rc="$mvn_rc"
  if (( rc == 0 && tee_rc != 0 )); then
    rc="$tee_rc"
  fi

  if (( rc == 0 )); then
    exit 0
  fi

  if (( mvn_rc != 0 && mvn_rc < 128 && attempt < max_attempts )) && LC_ALL=C grep -Eq -e "$transient_pattern" -- "$log_file"; then
    rm -f -- "$log_file"
    log_file=""
    sleep_sec=0
    if (( backoff > 0 )); then
      sleep_sec=$((backoff + RANDOM % 5))
    fi
    echo "WARN: Transient Maven registry error on attempt ${attempt}/${max_attempts} (exit ${mvn_rc}); retrying in ${sleep_sec}s." >&2
    if (( sleep_sec > 0 )); then
      sleep "$sleep_sec"
    fi
    backoff=$((backoff * 2))
    if (( backoff > 120 )); then
      backoff=120
    fi
    attempt=$((attempt + 1))
    continue
  fi

  exit "$rc"
done
