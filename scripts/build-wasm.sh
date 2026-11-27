#!/usr/bin/env bash
# Build crates/pulse-wasm for Node (crates/pulse-wasm/pkg-node) and the web
# client (web/pkg). Installs the wasm32 target and a matching wasm-bindgen CLI
# from crates.io if missing.
set -euo pipefail
cd "$(dirname "$0")/.."
WBG_VERSION=0.2.100
if ! rustup target list --installed 2>/dev/null | grep -q '^wasm32-unknown-unknown$'; then
  rustup target add wasm32-unknown-unknown
fi
if ! command -v wasm-bindgen >/dev/null || [[ "$(wasm-bindgen --version)" != *"$WBG_VERSION"* ]]; then
  cargo install wasm-bindgen-cli --version "$WBG_VERSION" --locked --quiet
fi
cargo build --quiet -p pulse-wasm --release --target wasm32-unknown-unknown
WASM=target/wasm32-unknown-unknown/release/pulse_wasm.wasm
wasm-bindgen --target nodejs --out-dir crates/pulse-wasm/pkg-node "$WASM"
wasm-bindgen --target web --out-dir web/pkg "$WASM"
echo "wasm: built crates/pulse-wasm/pkg-node and web/pkg"
