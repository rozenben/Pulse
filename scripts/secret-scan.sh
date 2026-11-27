#!/usr/bin/env bash
# Fail if any git-tracked (or staged/untracked-but-not-ignored) file contains
# private key material or if dev key paths are tracked.
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
files=$(git ls-files --cached --others --exclude-standard)

# 1. Forbidden paths.
bad_paths=$(printf '%s\n' "$files" | grep -E '(^|/)\.dev/|(^|/)keys/|\.(key|pem|p12|pfx|jks)$' | grep -vE '^(builder|buildstate)/' || true)
if [ -n "$bad_paths" ]; then
  echo "secret-scan: forbidden key paths tracked:" >&2
  printf '  %s\n' $bad_paths >&2
  fail=1
fi

# 2. Forbidden content. Patterns are assembled so this script does not match itself.
BEGIN='-----BEGIN'
pattern="${BEGIN} ([A-Z]+ )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,}|ghp_[0-9A-Za-z]{36}"
hits=$(printf '%s\n' "$files" | grep -vE '^(builder|buildstate)/' | while read -r f; do
  [ -f "$f" ] || continue
  grep -IlE -e "$pattern" -- "$f" 2>/dev/null || true
done)
if [ -n "$hits" ]; then
  echo "secret-scan: private key material found in:" >&2
  printf '  %s\n' $hits >&2
  fail=1
fi

# 3. The dev key dir must be ignored.
if ! git check-ignore -q .dev/keys/probe.key; then
  echo "secret-scan: .dev/keys is not gitignored" >&2
  fail=1
fi

[ "$fail" = 0 ] && echo "secret-scan: OK ($(printf '%s\n' "$files" | wc -l) files checked)"
exit "$fail"
