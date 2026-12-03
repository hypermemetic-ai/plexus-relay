#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
root=$(cd .. && pwd)
repos=$(cd ../../.. && pwd)
mls=${MLS_ROOT:-"$repos/plexus-transport-RELAY-4/crates/plexus-transport-mls"}
runtime=${PLEXUS_RT:-"$repos/fresh/plexus-rt"}
host=${PLEXUS_UI:-"$repos/plexus-ui-LAYERS-39"}
bindgen=${WASM_BINDGEN:-"$HOME/.cache/plexus-tools/wasm-bindgen-0.2.130/bin/wasm-bindgen"}
export CARGO_TARGET_DIR="${RELAY_BUILD_TARGET:-$root/target}"
mkdir -p build/pkg dist/pkg
# Read both mounted interfaces through an ephemeral, in-memory service.
PLEXUS_DATA= cargo run --locked --quiet --manifest-path ../Cargo.toml --example browser-ir -- "$PWD/build"
cargo build --locked --manifest-path ../../plexus-gen/Cargo.toml
for name in simple-relay outbox; do
  "$CARGO_TARGET_DIR/debug/plexus-gen" ts "build/$name.json" > "build/$name.plexus.ts"
done
cargo build --locked --target wasm32-unknown-unknown --release --manifest-path "$mls/browser/Cargo.toml"
"$bindgen" --target web --out-dir build/pkg "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/plexus_mls_browser.wasm"
cp "$runtime/plexus-rt.ts" build/
cp "$runtime/dist/plexus_proto_web.wasm" dist/
cp "$host/engine/js/host.js" dist/
cp build/pkg/* dist/pkg/
cp relay.ts pairing.ts storage.ts host.d.ts build/
"${TSC:-./node_modules/.bin/tsc}" -p tsconfig.json
