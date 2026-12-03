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
# Export the public relay tree and the mounts served on the paired connection.
PLEXUS_DATA= cargo run --locked --quiet --manifest-path ../Cargo.toml --example browser-ir -- "$PWD/build"
cargo build --locked --manifest-path ../../plexus-gen/Cargo.toml
for name in echo locus; do
  cargo run --locked --quiet --manifest-path ../local-relay/Cargo.toml --example echo-ir -- "$name" > "build/$name.json"
done
for name in simple-relay outbox echo locus; do
  "$CARGO_TARGET_DIR/debug/plexus-gen" ts "build/$name.json" > "build/$name.plexus.ts"
done
cargo build --locked --target wasm32-unknown-unknown --release --manifest-path "$mls/browser/Cargo.toml"
"$bindgen" --target web --out-dir build/pkg "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/plexus_mls_browser.wasm"
# Credit counts complete items. On a durable log a single item may already be
# many MiB. Use a two-item window in this page's copy of the pinned runtime.
# Fail the build if the runtime's tuning point changes.
credit='export const WINDOW = 256, TOP_UP = 128;'
grep -Fqx "$credit" "$runtime/plexus-rt.ts"
sed "s/^$credit$/export const WINDOW = 2, TOP_UP = 1;/" "$runtime/plexus-rt.ts" > build/plexus-rt.ts
cp "$runtime/dist/plexus_proto_web.wasm" dist/
cp "$host/engine/js/host.js" dist/
cp build/pkg/* dist/pkg/
cp relay.ts channel.ts terminals.ts pairing.ts storage.ts host.d.ts build/
"${TSC:-./node_modules/.bin/tsc}" -p tsconfig.json
