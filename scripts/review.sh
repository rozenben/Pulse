#!/usr/bin/env bash
# Guided review session: starts the stack, creates the simulated phone that
# approves your browser, starts a demo chat partner, and walks you through
# the steps in one terminal. Ctrl+C (or Enter at the end) stops everything.
#
#   make review                 # after `make setup`
#   PULSE_REVIEW_NEW_PHONE=1     # start over with a new simulated phone (new number)
#   PULSE_RUN_WEB_HOST=0.0.0.0  # set by `make docker-review` so the host can reach the web app
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
API_PORT=${PULSE_RUN_API_PORT:-8080}
WEB_PORT=${PULSE_RUN_WEB_PORT:-5173}
API="http://127.0.0.1:$API_PORT"
WEB="http://localhost:$WEB_PORT"
STATE_DIR="$ROOT/.dev/review"
PRIMARY_STATE="$STATE_DIR/phone.json"
PEER_LOG="$STATE_DIR/demo-peer.log"
mkdir -p "$STATE_DIR"

bold() { printf '\n\033[1m%s\033[0m\n' "$*"; }
step() { printf '\n\033[1;34m[%s]\033[0m %s\n' "$1" "$2"; }

PEER_PID=""
cleanup() {
  [[ -n "$PEER_PID" ]] && kill "$PEER_PID" 2>/dev/null || true
  echo
  echo "Stopping Pulse..."
  make -s stop >/dev/null 2>&1 || true
  echo "Stopped. Your data is kept in .dev/ (run 'make review' again to continue)."
}
trap cleanup EXIT
trap 'exit 130' INT TERM

bold "Pulse review session"
echo "Starting the database, Redis, the signature checker (BAV), the API and the web app."
echo "The first run compiles everything and takes a few minutes."
if curl -fsS "$API/healthz" >/dev/null 2>&1; then
  echo "Pulse is already running; reusing it."
else
  make -s run | grep -vE "pulse-devprimary|approve the QR|A browser is always|then approve|set -a" || true
fi
set -a; . .dev/env; set +a

if [[ "${PULSE_REVIEW_NEW_PHONE:-}" == 1 && -s "$PRIMARY_STATE" ]]; then
  mv "$PRIMARY_STATE" "$PRIMARY_STATE.$(date +%s).old"
  echo "Starting with a new simulated phone (new number). In the browser, click 'Forget this browser' first."
fi
if [[ ! -s "$PRIMARY_STATE" ]]; then
  .dev/bin/pulse-devprimary create --url "$API" --state "$PRIMARY_STATE" >/dev/null
fi
PHONE=$(sed -n 's/.*"phone": *"\([^"]*\)".*/\1/p' "$PRIMARY_STATE" | head -1)

bold "1. Sign up in your browser"
cat <<EOF
  Open $WEB in Chrome, Edge or Safari on this computer.

  Pulse needs a phone as your main device; a simulated phone stands in for it here.
  Its number is:   $PHONE

  - Type that number (with the +) and press Send code. A typo only shows up
    at the passkey step, as "a web credential cannot create an account".
  - Get the 6-digit code from the Dev outbox page: $WEB/#/outbox
  - Create the passkey. Your browser asks for your fingerprint, face or PIN
    (Touch ID, Windows Hello).
  - Nothing to copy: the simulated phone approves your browser by itself.
EOF

bold "2. Waiting for your browser to ask to link (up to 15 minutes)..."
APPROVED=""
LAST=""
for _ in $(seq 1 450); do
  if out=$(.dev/bin/pulse-devprimary approve-pending --url "$API" --state "$PRIMARY_STATE" 2>&1); then
    APPROVED=1
    break
  fi
  msg=$(printf '%s' "$out" | tail -n 1)
  if [[ "$out" != *"no browser is waiting"* && "$msg" != "$LAST" ]]; then
    echo "  Approval attempt failed: $msg"
    echo "  Retrying. If this repeats, click 'Forget this browser' in the page and sign up again."
    LAST=$msg
  fi
  sleep 2
done
if [[ -z "$APPROVED" ]]; then
  echo "  No browser asked to link within 15 minutes. Run the review again when you are ready."
  exit 1
fi
echo "  Approved. Your browser is now linked; it opens on Chats within a few seconds."

step 3 "Starting a demo chat partner..."
: >"$PEER_LOG"
make -s demo-peer >"$PEER_LOG" 2>&1 &
PEER_PID=$!
PEER_ID=""
for _ in $(seq 1 120); do
  PEER_ID=$(grep -o 'usr_[A-Za-z0-9]*' "$PEER_LOG" | head -1 || true)
  [[ -n "$PEER_ID" ]] && break
  kill -0 "$PEER_PID" 2>/dev/null || break
  sleep 1
done
if [[ -n "$PEER_ID" ]]; then
  PEER_PHONE=$(sed -n 's/.*"phone": *"\([^"]*\)".*/\1/p' .dev/demopeer/peer.json 2>/dev/null | head -1)
  echo "  Demo partner's phone number:   ${PEER_PHONE:-unknown}   (user id $PEER_ID)"
  echo "  In Chats, press New chat, type that number and press Start chat."
  echo "  It replies 'echo: ...' to every verified message."
else
  echo "  The demo partner did not start (see $PEER_LOG). Everything else still works."
fi

bold "4. Things to try (see docs/REVIEW.md for the full checklist)"
cat <<'EOF'
  - Chats: start a chat with the demo partner by phone number; tap the shield on a
    message to see what "Biometrically verified" means.
  - Chats: send a message to the demo partner. Each message asks for your fingerprint or face first.
  - Cancel the biometric prompt: nothing is sent and your draft is kept.
  - Friends: save the demo partner to your Friends list by phone number, then start a chat.
  - Settings: devices, quick-send (grace) settings, verified activity, light/dark theme.
  - Try it at phone size too (browser dev tools, or narrow the window).
EOF
bold "Press Enter here when you are done to stop Pulse."
read -r _ || true
