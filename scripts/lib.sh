# Shared helpers for Pulse dev scripts. Source, do not execute.
# shellcheck shell=bash

PULSE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEV_DIR="${PULSE_DEV_DIR:-$PULSE_ROOT/.dev}"
PG_BIN="${PG_BIN:-/usr/lib/postgresql/16/bin}"
PG_DATA="$DEV_DIR/pgdata"
PG_RUN="$DEV_DIR/run"
PG_LOG="$DEV_DIR/logs/postgres.log"
PG_PORT="${PULSE_PG_PORT:-54329}"
PG_DB="${PULSE_PG_DB:-pulse}"
PG_USER="${PULSE_PG_USER:-pulse}"
REDIS_PORT="${PULSE_REDIS_PORT:-63799}"
REDIS_DIR="$DEV_DIR/redis"
REDIS_PID="$DEV_DIR/run/redis.pid"
REDIS_LOG="$DEV_DIR/logs/redis.log"
KEY_DIR="$DEV_DIR/keys"
ENV_FILE="$DEV_DIR/env"

log() { printf '[pulse] %s\n' "$*" >&2; }
die() { printf '[pulse] ERROR: %s\n' "$*" >&2; exit 1; }

# Run a command as the postgres OS user when we are root (postgres refuses
# to run as root). Otherwise run it directly.
as_pg() {
  if [ "$(id -u)" = "0" ]; then
    runuser -u postgres -- "$@"
  else
    "$@"
  fi
}
