#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
check/build-boundaries
cargo build --locked --target-dir target --workspace
cargo build --locked --target-dir target --manifest-path ../plexus-locus/Cargo.toml --workspace
cargo build --locked --target-dir target --example check-service
cargo build --locked --target-dir target --manifest-path ../plexus-locus/Cargo.toml -p plexus-locus --example check-turn
npm --prefix browser ci --cache "$PWD/target/npm-cache" --no-audit --no-fund
npm --prefix browser run build
npm --prefix browser run test:contract
npm --prefix browser run test:desktop
node --test check/desktop.test.mjs
node --test check/evidence.test.mjs check/nonmember.test.mjs check/relay.test.mjs check/prototype.test.mjs browser/pair-recovery.test.mjs
node --test browser/paired.test.mjs browser/private.test.mjs
node --test check/channel.test.mjs
node --test check/join.test.mjs
node --test check/terminal.test.mjs
node --test check/channel-performance.test.mjs
node --test check/terminal-performance.test.mjs
