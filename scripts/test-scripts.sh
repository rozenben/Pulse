#!/usr/bin/env bash
# Self-tests for the dev scripts: idempotent dev-up, key placement, and that
# the secret scanner actually catches a planted private key (negative test).
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/lib.sh

pass() { printf '  ok   %s\n' "$1"; }
fail() { printf '  FAIL %s\n' "$1" >&2; exit 1; }

scripts/dev-up.sh >/dev/null 2>&1 || fail "dev-up first run"
scripts/dev-up.sh >/dev/null 2>&1 || fail "dev-up second run"
pass "dev-up is idempotent"

[ "$(psql "postgres://$PG_USER@127.0.0.1:$PG_PORT/$PG_DB?sslmode=disable" -qtA -c 'SELECT 1')" = "1" ] || fail "psql SELECT 1"
[ "$(redis-cli -p "$REDIS_PORT" PING)" = "PONG" ] || fail "redis PING"
pass "psql SELECT 1 and redis PING"

scripts/gen-dev-keys.sh >/dev/null 2>&1 || fail "gen-dev-keys"
before=$(sha256sum "$KEY_DIR/bav-receipt.key")
scripts/gen-dev-keys.sh >/dev/null 2>&1 || fail "gen-dev-keys second run"
[ "$before" = "$(sha256sum "$KEY_DIR/bav-receipt.key")" ] || fail "gen-dev-keys must not rotate existing keys"
[ "$(stat -c %a "$KEY_DIR/bav-receipt.key")" = "600" ] || fail "private key mode must be 0600"
git check-ignore -q "$KEY_DIR/bav-receipt.key" || fail "key dir must be gitignored"
openssl x509 -in "$KEY_DIR/test-attestation-root.crt" -noout -subject | grep -q "NOT FOR PRODUCTION" || fail "test root subject"
pass "dev keys generated idempotently into gitignored .dev/keys with 0600"

scripts/secret-scan.sh >/dev/null || fail "secret-scan must pass on a clean tree"
pass "secret-scan clean tree"

# Negative: plant an un-ignored file with a private key header; scan must fail.
plant="secret-scan-probe-$$.txt"
trap 'rm -f "$plant"' EXIT
{ printf -- '-----BEGIN '; printf 'EC PRIVATE KEY-----\nMHcCAQEE\n'; } >"$plant"
if scripts/secret-scan.sh >/dev/null 2>&1; then fail "secret-scan missed a planted private key"; fi
rm -f "$plant"
pass "secret-scan detects a planted private key"

echo "script tests: OK"
