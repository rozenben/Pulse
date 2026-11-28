#!/usr/bin/env bash
# `make stop`: stop what scripts/run.sh started (web, pulsed, BAV).
# Postgres and Redis keep running; use scripts/dev-down.sh for those.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
RUN_DIR="${PULSE_RUN_DIR:-$DEV_DIR/run-stack}"

# A zombie (exited, not yet reaped by a minimal container init) is not alive.
alive() {
  [ -r "/proc/$1/status" ] || return 1
  ! grep -Eq '^State:[[:space:]]+Z' "/proc/$1/status" 2>/dev/null
}

for n in web pulsed bav; do
  f="$RUN_DIR/$n.pid"
  [ -f "$f" ] || continue
  pid="$(cat "$f")"
  case "$pid" in ''|*[!0-9]*) rm -f "$f"; continue ;; esac
  # Each was started with setsid, so the pid leads its own process group:
  # signal the whole group, and defensively its children and the pid itself.
  kill -TERM -- "-$pid" 2>/dev/null || true
  pkill -TERM -P "$pid" 2>/dev/null || true
  kill -TERM "$pid" 2>/dev/null || true
  for _ in $(seq 1 50); do alive "$pid" || break; sleep 0.1; done
  kill -KILL -- "-$pid" 2>/dev/null || true
  kill -KILL "$pid" 2>/dev/null || true
  rm -f "$f"
done
log "stack stopped"
