#!/usr/bin/env bash
# Generate dev-only key material into .dev/keys (gitignored). Idempotent:
# existing keys are kept; pass --force to regenerate everything.
#
# This directory is the file-based software keystore that stands in for
# KMS/HSM (see docs/DEVIATIONS.md). Nothing generated here may be committed,
# and the test attestation root is trusted ONLY when PULSE_ENV=dev|test.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

force=0
[ "${1:-}" = "--force" ] && force=1

command -v openssl >/dev/null || die "openssl is required"
umask 077
mkdir -p "$KEY_DIR"
chmod 700 "$KEY_DIR"

need() { [ "$force" = 1 ] || [ ! -s "$KEY_DIR/$1" ]; }

p256_key() { # name
  local f="$KEY_DIR/$1.key"
  if need "$1.key"; then
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out "$f" 2>/dev/null
    openssl pkey -in "$f" -pubout -out "$KEY_DIR/$1.pub" 2>/dev/null
    log "generated $1 (P-256)"
  fi
}

secret32() { # name
  if need "$1"; then
    openssl rand -hex 32 >"$KEY_DIR/$1"
    log "generated $1 (256-bit secret)"
  fi
}

# BAV receipt signing key (bav_receipt_sig, §10.2) and verification-token key (§4.6).
p256_key bav-receipt
p256_key bav-vtoken
# Session/access-token signing key (Auth service).
p256_key session-signing
# Key-transparency log tree-head signing key (§19.8).
p256_key kt-log
# Audit archive signing key (hourly Merkle roots over message_assertions, §17.8).
p256_key audit-archive
# Software keystore master key (KMS stand-in) used to wrap service secrets.
secret32 keystore-master.hex
# TURN credential HMAC secret (§18.2, 10-minute credentials).
secret32 turn-hmac.hex
# BAV internal-RPC caller allow-list: one shared HMAC key per caller.
secret32 bav-caller-pulsed.hex
secret32 bav-caller-test.hex

# Dev/test attestation root CA. The simulator issues device attestation
# certificates under it. Production config never trusts it.
if need test-attestation-root.crt || need test-attestation-root.key; then
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve \
    -out "$KEY_DIR/test-attestation-root.key" 2>/dev/null
  openssl req -x509 -new -key "$KEY_DIR/test-attestation-root.key" -sha256 -days 3650 \
    -subj "/O=Pulse DEV/CN=Pulse DEV TEST Attestation Root - NOT FOR PRODUCTION" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$KEY_DIR/test-attestation-root.crt" 2>/dev/null
  log "generated test attestation root"
fi

# Public certificate may be world-readable; private material stays 0600.
chmod 600 "$KEY_DIR"/*.key "$KEY_DIR"/*.hex
chmod 644 "$KEY_DIR"/*.pub "$KEY_DIR"/*.crt
log "dev keys present in $KEY_DIR"
