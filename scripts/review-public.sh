#!/usr/bin/env bash
# Public review mode (PUB1, DEV ONLY): run Pulse on this PC and use it from
# real phones over the internet.
#
#   make review-public            (or: bash scripts/review-public.sh)
#   bash scripts/docker-review.sh public
#
# Starts Postgres/Redis, the BAV, pulsed, a public tunnel and pulse-review
# (the password gate in front of the web app and API). Prints the public
# HTTPS URL, the review password and a QR code of the URL, then waits for
# Enter and shuts everything down.
#
# Accounts across runs: a passkey only works on the URL it was created on.
#   - Same URL again (ngrok static domain): accounts are kept. The browser
#     that signed up with a number still owns it (the gate's cookie key is
#     persisted in $STATE/gate.key), nobody else can claim it.
#   - New URL (every Cloudflare quick tunnel): the accounts the helper made
#     under the old URL can never be signed into again, so they are retired
#     at start and their phone numbers can sign up afresh.
#
# Environment:
#   PULSE_REVIEW_PASSWORD    use this password instead of a generated one
#   NGROK_AUTHTOKEN + NGROK_DOMAIN   stable URL with an ngrok static domain
#                            (default: Cloudflare quick tunnel, no account)
#   PULSE_REVIEW_TUNNEL      cloudflared | ngrok | none (none needs PULSE_REVIEW_PUBLIC_URL;
#                            used by the tests with a simulated public origin)
#   PULSE_REVIEW_TRUSTED_PROXY  forwarding header the gate trusts from a loopback peer:
#                            cloudflared | ngrok | none (default: the tunnel in use;
#                            tests with TUNNEL=none set ngrok to model distinct visitors)
#   PULSE_REVIEW_AUTO_PRIMARY=0  turn off auto-provisioned simulated primaries
#   PULSE_REVIEW_RESET=1     retire every review account the helper created and
#                            release its phone number (see "Accounts across runs")
#   PULSE_REVIEW_STATE       helper state dir (default .dev/review-public; the
#                            tests use their own so they never touch yours)
#   PULSE_REVIEW_PORT        local port of the gate (default 8443)
#   PULSE_REVIEW_NONINTERACTIVE=1  start, write $RUN_DIR/review.env and exit
#                            (stop later with `make stop`)
set -euo pipefail
. "$(dirname "$0")/lib.sh"
cd "$PULSE_ROOT"

# The password gate and auto-provisioned primaries are dev/review-only.
if [ -n "${PULSE_ENV:-}" ] && [ "$PULSE_ENV" != dev ]; then
  die "public review mode only runs with PULSE_ENV=dev (got '$PULSE_ENV')"
fi
export PULSE_ENV=dev

CLOUDFLARED_VERSION=2025.8.1   # keep in sync with deploy/toolbox.Dockerfile
NGROK_JS_VERSION=1.8.1
RUN_DIR="${PULSE_RUN_DIR:-$DEV_DIR/run-stack}"
export PULSE_RUN_DIR="$RUN_DIR"
PORT="${PULSE_REVIEW_PORT:-8443}"
API_PORT="${PULSE_RUN_API_PORT:-8080}"
STATE="${PULSE_REVIEW_STATE:-$DEV_DIR/review-public}"
TUNNEL_PID_FILE="$DEV_DIR/review-public/tunnel.pid"   # scripts/stop.sh looks here
mkdir -p "$STATE" "$RUN_DIR" "$DEV_DIR/bin" "$DEV_DIR/review-public"
chmod 700 "$STATE"

PASSWORD="${PULSE_REVIEW_PASSWORD:-}"
if [ -z "$PASSWORD" ]; then
  PASSWORD="$(LC_ALL=C tr -dc 'a-km-zA-HJ-NP-Z2-9' </dev/urandom | head -c 20 || true)"
fi
[ "${#PASSWORD}" -ge 12 ] || die "PULSE_REVIEW_PASSWORD must be at least 12 characters"

TUNNEL="${PULSE_REVIEW_TUNNEL:-}"
if [ -z "$TUNNEL" ]; then
  if [ -n "${NGROK_AUTHTOKEN:-}" ] && [ -n "${NGROK_DOMAIN:-}" ]; then TUNNEL=ngrok; else TUNNEL=cloudflared; fi
fi

stop_tunnel() {
  [ -f "$TUNNEL_PID_FILE" ] || return 0
  local pid; pid="$(cat "$TUNNEL_PID_FILE")"
  kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
  rm -f "$TUNNEL_PID_FILE"
}
cleanup() {
  echo; echo "Stopping Pulse..."
  stop_tunnel
  "$PULSE_ROOT/scripts/stop.sh" >/dev/null 2>&1 || true
  echo "Stopped. Data is kept in .dev/. Accounts stay usable when you start again on the same URL"
  echo "(ngrok static domain); with a new quick-tunnel URL, sign up again with the same number."
}

ensure_cloudflared() {
  if command -v cloudflared >/dev/null 2>&1; then CLOUDFLARED=cloudflared; return; fi
  CLOUDFLARED="$DEV_DIR/bin/cloudflared-$CLOUDFLARED_VERSION"
  [ -x "$CLOUDFLARED" ] && return
  local arch; arch="$(uname -m)"; case "$arch" in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; esac
  log "downloading cloudflared $CLOUDFLARED_VERSION"
  curl -fsSL -o "$CLOUDFLARED.tmp" \
    "https://github.com/cloudflare/cloudflared/releases/download/$CLOUDFLARED_VERSION/cloudflared-linux-$arch" \
    || die "could not download cloudflared; install it (https://github.com/cloudflare/cloudflared) and retry"
  chmod +x "$CLOUDFLARED.tmp" && mv "$CLOUDFLARED.tmp" "$CLOUDFLARED"
}

# 1. Build (the gate serves the production build of the web app).
if [ "${PULSE_RUN_SKIP_BUILD:-0}" != 1 ]; then
  echo "Building Pulse (the first run takes a few minutes)..."
  PULSE_RUN_BUILD_ONLY=1 "$PULSE_ROOT/scripts/run.sh" >/dev/null
  (cd web && npm run --silent build >/dev/null)
fi
[ -x "$DEV_DIR/bin/pulse-review" ] || (cd services && go build -o "$DEV_DIR/bin/pulse-review" ./cmd/pulse-review)

PULSE_RUN_DIR="$RUN_DIR" "$PULSE_ROOT/scripts/stop.sh" >/dev/null 2>&1 || true
stop_tunnel
[ "${PULSE_REVIEW_NONINTERACTIVE:-0}" = 1 ] || { trap cleanup EXIT; trap 'exit 130' INT TERM; }

# 2. The public URL (the tunnel forwards to the gate, which starts in step 4).
TLOG="$STATE/tunnel.log"; : >"$TLOG"
case "$TUNNEL" in
  cloudflared)
    ensure_cloudflared
    setsid "$CLOUDFLARED" tunnel --no-autoupdate --url "http://127.0.0.1:$PORT" >"$TLOG" 2>&1 &
    echo $! >"$TUNNEL_PID_FILE"
    PUBLIC_URL=""
    for _ in $(seq 1 120); do
      PUBLIC_URL="$(grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' "$TLOG" | head -1 || true)"
      [ -n "$PUBLIC_URL" ] && break
      kill -0 "$(cat "$TUNNEL_PID_FILE")" 2>/dev/null || break
      sleep 0.5
    done
    [ -n "$PUBLIC_URL" ] || { tail -n 20 "$TLOG" >&2; die "the Cloudflare quick tunnel did not start (see $TLOG)"; }
    ;;
  ngrok)
    if ! node -e 'require("@ngrok/ngrok")' 2>/dev/null && [ ! -d /opt/pulse-tools/node_modules/@ngrok/ngrok ]; then
      mkdir -p "$DEV_DIR/tools"
      [ -d "$DEV_DIR/tools/node_modules/@ngrok/ngrok" ] || \
        (cd "$DEV_DIR/tools" && npm install --silent --no-audit --no-fund --save-exact "@ngrok/ngrok@$NGROK_JS_VERSION")
      export PULSE_NGROK_MODULE="$DEV_DIR/tools/node_modules/@ngrok/ngrok"
    fi
    setsid node scripts/ngrok-forward.mjs "127.0.0.1:$PORT" >"$TLOG" 2>&1 &
    echo $! >"$TUNNEL_PID_FILE"
    PUBLIC_URL=""
    for _ in $(seq 1 60); do
      PUBLIC_URL="$(sed -n 's/^url=//p' "$TLOG" | head -1)"
      [ -n "$PUBLIC_URL" ] && break
      kill -0 "$(cat "$TUNNEL_PID_FILE")" 2>/dev/null || break
      sleep 0.5
    done
    [ -n "$PUBLIC_URL" ] || { tail -n 20 "$TLOG" >&2; die "ngrok did not start (see $TLOG)"; }
    ;;
  none)
    PUBLIC_URL="${PULSE_REVIEW_PUBLIC_URL:?PULSE_REVIEW_TUNNEL=none needs PULSE_REVIEW_PUBLIC_URL}"
    ;;
  *) die "unknown PULSE_REVIEW_TUNNEL '$TUNNEL'" ;;
esac
PUBLIC_URL="${PUBLIC_URL%/}"

# 3. The stack, with WebAuthn RP ID / origin and DPoP htu from the public URL.
PULSE_STOP_KEEP_TUNNEL=1 PULSE_RUN_SKIP_BUILD=1 PULSE_RUN_PUBLIC_URL="$PUBLIC_URL" "$PULSE_ROOT/scripts/run.sh" >"$STATE/run.log" 2>&1 \
  || { tail -n 30 "$STATE/run.log" >&2; die "the stack did not start"; }

# 4. The password gate in front of the web app and the API.
set -a; . "$ENV_FILE"; set +a
PULSE_ENV=dev PULSE_REVIEW_TUNNEL="${PULSE_REVIEW_TRUSTED_PROXY:-$TUNNEL}" PULSE_REVIEW_PASSWORD="$PASSWORD" PULSE_PUBLIC_URL="$PUBLIC_URL" \
  PULSE_REVIEW_ADDR="127.0.0.1:$PORT" PULSE_REVIEW_API="http://127.0.0.1:$API_PORT" \
  PULSE_REVIEW_STATIC="$PULSE_ROOT/web/build" PULSE_REVIEW_AUTO_PRIMARY="${PULSE_REVIEW_AUTO_PRIMARY:-1}" \
  PULSE_REVIEW_DEVPRIMARY_BIN="$DEV_DIR/bin/pulse-devprimary" PULSE_REVIEW_STATE_DIR="$STATE/primaries" \
  PULSE_REVIEW_KEY_FILE="$STATE/gate.key" PULSE_REVIEW_RESET="${PULSE_REVIEW_RESET:-0}" \
  setsid "$DEV_DIR/bin/pulse-review" >"$RUN_DIR/review.log" 2>&1 &
echo $! >"$RUN_DIR/review.pid"
for _ in $(seq 1 100); do
  if [ -n "${PULSE_REVIEW_TLS_CERT:-}" ]; then probe="https://127.0.0.1:$PORT/"; else probe="http://127.0.0.1:$PORT/"; fi
  code="$(curl -sk -o /dev/null -w '%{http_code}' "$probe" || true)"
  [ "$code" = 401 ] && break
  kill -0 "$(cat "$RUN_DIR/review.pid")" 2>/dev/null || { cat "$RUN_DIR/review.log" >&2; die "pulse-review exited"; }
  sleep 0.1
done
[ "$code" = 401 ] || die "pulse-review did not come up"

umask 077
printf 'PULSE_REVIEW_URL=%s\nPULSE_REVIEW_PASSWORD=%s\n' "$PUBLIC_URL" "$PASSWORD" >"$RUN_DIR/review.env"

cat <<EOF

  Pulse public review is running.

    URL:       $PUBLIC_URL
    Password:  $PASSWORD

  Open the URL on your phone (scan the QR code), enter the password, then sign up
  with your own phone number. The one-time code appears on the page (no SMS is sent).
  Your phone's fingerprint or face unlock signs every message and post.
  Send your friend the URL and the password; they sign up with their own number.

EOF
RETIRED="$(sed -n 's/.*review: retired \([0-9][0-9]*\) review account.*/\1/p' "$RUN_DIR/review.log" | head -1)"
if [ -n "$RETIRED" ]; then
  echo "  Note: $RETIRED review account(s) from an earlier run were retired (their passkeys only"
  echo "  worked on the previous URL). Those phone numbers can sign up again now."
  echo
fi
node web/scripts/qr.mjs "$PUBLIC_URL" || true
[ "${PULSE_REVIEW_NONINTERACTIVE:-0}" = 1 ] && exit 0
echo "Logs: $RUN_DIR/*.log   Press Enter here to stop Pulse."
read -r _ || true
