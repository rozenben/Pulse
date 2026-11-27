#!/usr/bin/env bash
# Smoke test for cmd/pulsed: start the real binary under production and dev
# config and check that dev-only endpoints exist only in dev. Needs dev-up.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

bin="$DEV_DIR/bin/pulsed"
mkdir -p "$DEV_DIR/bin" "$DEV_DIR/logs"
(cd "$PULSE_ROOT/services" && go build -o "$bin" ./cmd/pulsed)

pid=""
cleanup() { [ -n "$pid" ] && kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null; true; }
trap cleanup EXIT

start() { # env port
  PULSE_ENV="$1" PULSE_HTTP_ADDR="127.0.0.1:$2" "$bin" >"$DEV_DIR/logs/pulsed-smoke-$1.log" 2>&1 &
  pid=$!
  for _ in $(seq 1 100); do
    curl -fsS "http://127.0.0.1:$2/healthz" >/dev/null 2>&1 && return 0
    kill -0 "$pid" 2>/dev/null || { cat "$DEV_DIR/logs/pulsed-smoke-$1.log" >&2; die "pulsed ($1) exited"; }
    sleep 0.1
  done
  die "pulsed ($1) did not become healthy"
}
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }

port=$((20000 + RANDOM % 20000))
start production "$port"
[ "$(code -X POST -d '{"seconds":60}' "http://127.0.0.1:$port/v1/dev/clock/advance")" = 404 ] || die "production: clock advance not 404"
[ "$(code "http://127.0.0.1:$port/v1/dev/outbox")" = 404 ] || die "production: dev outbox not 404"
[ "$(code -X POST "http://127.0.0.1:$port/v1/dev/jobs/queue-tick")" = 404 ] || die "production: queue tick not 404"
[ "$(code "http://127.0.0.1:$port/v1/sessions/current")" = 401 ] || die "production: unauthenticated session read not 401"
[ "$(code "http://127.0.0.1:$port/readyz")" = 200 ] || die "production: not ready"
cleanup; pid=""

port=$((port + 1))
start dev "$port"
[ "$(code -X POST -d '{"seconds":60}' "http://127.0.0.1:$port/v1/dev/clock/advance")" = 200 ] || die "dev: clock advance not 200"
[ "$(code "http://127.0.0.1:$port/v1/dev/outbox")" = 200 ] || die "dev: dev outbox not 200"
qt="$(code -X POST "http://127.0.0.1:$port/v1/dev/jobs/queue-tick")"
[ "$qt" = 200 ] || [ "$qt" = 500 ] || die "dev: queue tick returned $qt"
log "pulsed smoke: OK"
