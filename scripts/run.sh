#!/usr/bin/env bash
# `make run`: bring up the whole dev stack in one command —
# Postgres + Redis (dev-up), the BAV, pulsed and the web dev server (Vite,
# proxying /v1 to pulsed). Idempotent: stops a previous run first.
#
# Ports: PULSE_RUN_WEB_PORT (5173), PULSE_RUN_API_PORT (8080),
#        PULSE_RUN_BAV_PORT (7471). State/logs: $PULSE_RUN_DIR (.dev/run-stack).
# PULSE_RUN_SKIP_BUILD=1 skips the builds; PULSE_RUN_BUILD_ONLY=1 only builds.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

WEB_PORT="${PULSE_RUN_WEB_PORT:-5173}"
API_PORT="${PULSE_RUN_API_PORT:-8080}"
BAV_PORT="${PULSE_RUN_BAV_PORT:-7471}"
RUN_DIR="${PULSE_RUN_DIR:-$DEV_DIR/run-stack}"
BIN="$DEV_DIR/bin"

mkdir -p "$BIN"

"$PULSE_ROOT/scripts/dev-up.sh" >/dev/null
"$PULSE_ROOT/scripts/gen-dev-keys.sh" >/dev/null
set -a; . "$ENV_FILE"; set +a

if [ "${PULSE_RUN_SKIP_BUILD:-0}" != 1 ]; then
  log "building BAV, simulator, pulsed, pulse-devprimary, WASM and web deps"
  (cd "$PULSE_ROOT" && cargo build -q -p pulse-bav -p pulse-sim -p pulse-client)
  (cd "$PULSE_ROOT/services" && go build -o "$BIN/pulsed" ./cmd/pulsed && go build -o "$BIN/pulse-devprimary" ./cmd/pulse-devprimary && go build -o "$BIN/pulse-review" ./cmd/pulse-review)
  "$PULSE_ROOT/scripts/build-wasm.sh" >/dev/null
  if [ ! -d "$PULSE_ROOT/web/node_modules" ]; then (cd "$PULSE_ROOT/web" && npm ci --no-audit --no-fund --silent); fi
fi

[ "${PULSE_RUN_BUILD_ONLY:-0}" = 1 ] && exit 0
PULSE_RUN_DIR="$RUN_DIR" "$PULSE_ROOT/scripts/stop.sh" >/dev/null 2>&1 || true
mkdir -p "$RUN_DIR"

# Never adopt a listener we did not start: a stale server on one of our ports
# would answer the health checks below and hide a failed start.
port_busy() {
  local h
  for h in 127.0.0.1 ::1; do
    (exec 3<>"/dev/tcp/$h/$1") 2>/dev/null && return 0
  done
  return 1
}
for spec in "web:$WEB_PORT" "pulsed:$API_PORT" "bav:$BAV_PORT"; do
  if port_busy "${spec#*:}"; then
    die "port ${spec#*:} (${spec%%:*}) is already in use; stop that process (or run 'make stop') and retry"
  fi
done

origins="http://localhost:$WEB_PORT,http://127.0.0.1:$WEB_PORT"
rp_id=localhost
# Public review mode (scripts/review-public.sh): WebAuthn RP ID, allowed
# origin and the DPoP htu origin all come from the public (tunnel) URL.
PUBLIC_URL="${PULSE_RUN_PUBLIC_URL:-}"
public_host=""
if [ -n "$PUBLIC_URL" ]; then
  PUBLIC_URL="${PUBLIC_URL%/}"
  public_host="${PUBLIC_URL#*://}"; public_host="${public_host%%/*}"
  rp_id="${public_host%%:*}"
  origins="$PUBLIC_URL"
fi
wait_http() { # url pid name
  for _ in $(seq 1 300); do
    kill -0 "$2" 2>/dev/null || { tail -n 40 "$RUN_DIR/$3.log" >&2; die "$3 exited"; }
    curl -s -o /dev/null "$1" 2>/dev/null && return 0
    sleep 0.1
  done
  tail -n 40 "$RUN_DIR/$3.log" >&2; die "$3 did not become healthy"
}

PULSE_ENV=dev PULSE_BAV_ADDR="127.0.0.1:$BAV_PORT" PULSE_WEBAUTHN_DEV_PLATFORM=1 \
  PULSE_WEBAUTHN_DEV_ALLOW_SYNCED="${PULSE_WEBAUTHN_DEV_ALLOW_SYNCED:-1}" \
  PULSE_WEBAUTHN_ORIGINS="$origins" PULSE_WEBAUTHN_RP_ID="$rp_id" \
  setsid "$PULSE_ROOT/target/debug/pulse-bav" >"$RUN_DIR/bav.log" 2>&1 &
echo $! >"$RUN_DIR/bav.pid"
wait_http "http://127.0.0.1:$BAV_PORT/internal/v1/health" "$(cat "$RUN_DIR/bav.pid")" bav

PULSE_ENV=dev PULSE_HTTP_ADDR="127.0.0.1:$API_PORT" PULSE_BAV_URL="http://127.0.0.1:$BAV_PORT" \
  PULSE_BAV_CALLER=pulsed PULSE_BLOB_DIR="$RUN_DIR/blobs" PULSE_PUBLIC_URL="$PUBLIC_URL" \
  setsid "$BIN/pulsed" >"$RUN_DIR/pulsed.log" 2>&1 &
echo $! >"$RUN_DIR/pulsed.pid"
wait_http "http://127.0.0.1:$API_PORT/healthz" "$(cat "$RUN_DIR/pulsed.pid")" pulsed

# The subshell execs setsid, so $! is the session/group leader that stop.sh
# signals (not a wrapper shell, which would leave Vite orphaned).
(cd "$PULSE_ROOT/web" && PULSE_ALLOWED_HOSTS="${public_host%%:*}" PULSE_API_URL="http://127.0.0.1:$API_PORT" \
  exec setsid node node_modules/vite/bin/vite.js --port "$WEB_PORT" --strictPort --host "${PULSE_RUN_WEB_HOST:-localhost}") \
  >"$RUN_DIR/web.log" 2>&1 &
echo $! >"$RUN_DIR/web.pid"
wait_http "http://localhost:$WEB_PORT/" "$(cat "$RUN_DIR/web.pid")" web

cat >"$RUN_DIR/stack.env" <<EOF
PULSE_RUN_WEB_URL=http://localhost:$WEB_PORT
PULSE_RUN_API_URL=http://127.0.0.1:$API_PORT
EOF

cat <<EOF

  Pulse is running.
    Web app:     http://localhost:$WEB_PORT
    OTP codes:   http://localhost:$WEB_PORT/#/outbox  (dev outbox page; API: /v1/dev/outbox)
    API:         http://127.0.0.1:$API_PORT   BAV: http://127.0.0.1:$BAV_PORT
    Logs:        $RUN_DIR/*.log
    A browser is always a LINKED device: create a phone primary with
      set -a; . .dev/env; set +a; .dev/bin/pulse-devprimary create --url http://127.0.0.1:$API_PORT
    then approve the QR shown in the web app with
      .dev/bin/pulse-devprimary approve --url http://127.0.0.1:$API_PORT --qr '<qr>'
    Stop with: make stop
EOF
