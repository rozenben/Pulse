#!/usr/bin/env bash
# Idempotently stop the local dev data plane. Data in .dev/ is kept;
# pass --purge to delete it (keys are kept unless --purge-keys is also given).
set -euo pipefail
. "$(dirname "$0")/lib.sh"

purge=0; purge_keys=0
for a in "$@"; do
  case "$a" in
    --purge) purge=1 ;;
    --purge-keys) purge_keys=1 ;;
    *) die "unknown argument: $a" ;;
  esac
done

if [ -s "$PG_DATA/PG_VERSION" ] && as_pg "$PG_BIN/pg_ctl" -D "$PG_DATA" status >/dev/null 2>&1; then
  log "stopping PostgreSQL"
  as_pg "$PG_BIN/pg_ctl" -D "$PG_DATA" -m fast -w stop >/dev/null
else
  log "PostgreSQL not running"
fi

if redis-cli -p "$REDIS_PORT" PING >/dev/null 2>&1; then
  log "stopping Redis"
  redis-cli -p "$REDIS_PORT" SHUTDOWN NOSAVE >/dev/null 2>&1 || true
else
  log "Redis not running"
fi

if [ "$purge" = 1 ]; then
  log "purging $PG_DATA $REDIS_DIR $ENV_FILE"
  rm -rf "$PG_DATA" "$REDIS_DIR" "$ENV_FILE"
fi
if [ "$purge_keys" = 1 ]; then
  log "purging $KEY_DIR"
  rm -rf "$KEY_DIR"
fi
exit 0
