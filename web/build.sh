#!/usr/bin/env bash
# Builds the static verifier site into web/dist (what GitHub Pages serves).
# Requires: rustup target wasm32-unknown-unknown, and wasm-bindgen-cli matching Cargo.lock.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build -p pq-seal-web --target wasm32-unknown-unknown --profile wasm
rm -rf web/dist
mkdir -p web/dist/examples
cp -r web/site/. web/dist/
wasm-bindgen --target web --no-typescript --out-dir web/dist/pkg \
    target/wasm32-unknown-unknown/wasm/pq_seal_web.wasm
cp examples/sample-agreement.pdf examples/sample-agreement.pdf.p7s examples/platform-pq.crt web/dist/examples/

echo "Built web/dist ($(du -h web/dist/pkg/pq_seal_web_bg.wasm | cut -f1) wasm)"
