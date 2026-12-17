#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
root=$(cd .. && pwd)
repos=$(cd ../../.. && pwd)
mls=${MLS_ROOT:-"$root/../plexus-transport/crates/plexus-transport-mls"}
runtime=${PLEXUS_RT:-"$root/../plexus-rt"}
host=${PLEXUS_UI:-"$repos/plexus-ui-LAYERS-39"}
bindgen=${WASM_BINDGEN:-"$HOME/.cache/plexus-tools/wasm-bindgen-0.2.130/bin/wasm-bindgen"}
export CARGO_TARGET_DIR="${RELAY_BUILD_TARGET:-$root/target}"
mkdir -p build/pkg dist/pkg
# Export the public relay tree and the mounts served on the paired connection.
PLEXUS_DATA= cargo run --locked --quiet --manifest-path ../Cargo.toml --example browser-ir -- "$PWD/build"
cargo build --locked --manifest-path ../../plexus-gen/Cargo.toml
for name in echo dispatch provisioning desktop turn transfer; do
  cargo run --locked --quiet --manifest-path ../../plexus-locus/Cargo.toml --example echo-ir -- "$name" > "build/$name.json"
done
for name in simple-relay outbox echo dispatch provisioning desktop turn transfer; do
  "$CARGO_TARGET_DIR/debug/plexus-gen" ts "build/$name.json" > "build/$name.plexus.ts"
done
cargo build --locked --target wasm32-unknown-unknown --release --manifest-path "$mls/browser/Cargo.toml"
"$bindgen" --target web --out-dir build/pkg "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/plexus_mls_browser.wasm"
# Apply the device's credit policy to our copy of the pinned runtime.
cp "$runtime/plexus-rt.ts" build/
(cd "$root" && git apply --directory=browser/build browser/stream-credit.patch)
codec=$("$runtime/scripts/codec.sh")
cp "$codec" dist/plexus_proto_web.wasm
cp "$host/engine/js/host.js" dist/
cargo build --locked --release --target wasm32-unknown-unknown --manifest-path private/Cargo.toml
"$bindgen" --target web --out-dir build/pkg "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/locus_private.wasm"
cp build/pkg/* dist/pkg/
cp relay.ts paired.ts channel.ts terminals.ts pairing.ts storage.ts host.d.ts build/
"${TSC:-./node_modules/.bin/tsc}" -p tsconfig.json
bash desktop-build.sh
