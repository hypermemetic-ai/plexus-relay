# Check the loopback relay

Run `./check/run.sh` from this checkout with Node 24, Chromium, the Rust wasm32-unknown-unknown target and the sibling worktrees required by `browser/build.sh`. The browser lockfile pins Playwright Core. Set `PLAYWRIGHT_MODULE` to use an alternative installed Playwright module. Set `CHROMIUM` to the headless Chromium executable to select a specific installation. The script builds the binaries, generates the client, tests the renamed method and runs Chromium on a bare localhost document. It creates a disposable private directory for each scenario.

The service admits a single test person on a loopback WebSocket. Each application payload crosses the generated client, the actual service store, and the local relay's private peer connection. The checker compares both captures of each directional transfer with the bytes of the corresponding database entry. It reads the SQLite files (including WAL sidecars), service stderr including the fixture’s verbose RPC request log, and all Plexus frames captured on both channels after transport decoding. It searches each for twenty unpredictable marks sent by the browser and returned by Echo, in raw, hex, base64 and base64url forms. It also searches for the pairing secret. The deliberate clear control goes through the generated client on the same connection and has to be visible in all three sets of evidence.

The non-member gets the whole service database, log, frames, and service TLS seed. The check also supplies the genuine public group ID, MLS public key and fingerprint. It tests candidate pairing keys against the enrollment and uses an independent same-ID MLS group for the private messages. It verifies that its own control message opens successfully. The record below describes a finite run against this build. Traffic reveals the person, destination, direction, times, offsets, message sizes and visible MLS headers. The test trusts the client served to the browser, the local machine and the authenticator implementation. It does not cover a maliciously replaced browser bundle, stolen endpoint state, side channels or deployed sign-in.

## Run record, 2026-12-03

From `simple-relay/` with Node 24.20.0, Playwright 1.62.1 and headless Chromium 151.0.7922.34, using Chromium's virtual CTAP2 authenticator with user verification enabled. The command exited 0.

```sh
./check/run.sh > target/relay-check-final.log 2>&1
```

| Command executed by the script | Result |
| --- | --- |
| `cargo build --locked --target-dir target --workspace` | Pass, including both service and local binaries |
| `cargo build --locked --target-dir target --example check-service` | Pass |
| `npm --prefix browser ci --cache "$PWD/target/npm-cache" --no-audit --no-fund` | Pass |
| `npm --prefix browser run build` | Pass, including IR export, client generation, Wasm and TypeScript |
| `npm --prefix browser run test:contract` | 2 passed |
| `node --test check/evidence.test.mjs check/nonmember.test.mjs check/relay.test.mjs browser/pair-recovery.test.mjs` | 14 passed including the enclosing round-trip test, zero failed or skipped |

| Scenario | Test name | Result |
| --- | --- | --- |
| First device and round trip | first device: one registration, hello opened from Echo | Pass |
| Substituted key or Welcome for this device and group | substituted MLS key and targeted rogue Welcome are refused | Pass |
| A spent or locally expired secret, fresh key package and registration | fresh registrations under a spent or locally expired secret create no membership | Pass |
| No further touch | a hundred messages with no further touch | Pass |
| Marks and clear control | 20 marked messages each way are absent; deliberate clear control is visible | Pass |
| Non-member with service holdings | a non-member holding the relay files and service key opens no entry | Pass |
| Renamed method | renamed method fails at the generated send call | Pass |
| Changed parameter type | changed parameter type fails at the generated send call | Pass |
| Recover opened text after a failed write and a reload | aborted open restores the ratchet; committed text survives reload before display | Pass |
| Duplicate send, lost reply and retention | lost send reply retries identical bytes; retention gap resumes at first survivor | Pass |
| Reissue after a dropped pairing request | a newly issued invitation replaces a dropped sealed registration | Pass |
| Recover a Welcome after expiry | a reloaded browser recovers a posted Welcome after expiry without the secret | Pass |
| Scanner controls | each supported marker spelling is detected | Pass |
| Capture coverage control | both endpoints of each direction must have captured the actual entry | Pass |
| Non-member audit control | a pairing decryption key held by the service fails the non-member check | Pass |

The non-member tried 204 stored entries, comprising one encrypted registration, one Welcome and 202 MLS private messages. It opened zero. The checker found zero of the twenty marks or the pairing secret in the service evidence. The deliberate clear mark was present in the database, log and frames. After stopping the service, the checker searched all 1,148 captured Plexus frames. On the browser connection the service received 217 and sent 311. On the door connection it received 310 and sent 310. Handshake timing and idle position calls can change the frame counts on another run.

## Native build and regression checks

All commands below ran from `simple-relay/` on 2026-12-03.

| Command | Result |
| --- | --- |
| `cargo build --locked --target-dir target -p simple-relay -p local-relay` | Both crates built |
| `cargo test --locked --target-dir target -p local-relay --test pair_command pair_command_prints_one_invitation_and_rotates_only_its_secret` | 1 passed |
| `cargo test --locked --target-dir target -p local-relay --lib pairing::tests` | 2 passed, including a wrong challenge and a fresh enrollment using a spent secret |
| `cargo test --locked --target-dir target -p local-relay --lib -- reopened_store_scopes_cursors_gaps_and_pending_echoes_to_the_admission a_lost_post_answer_is_retried_after_reopening_without_a_second_outbox_entry` | 2 passed |
| `SIMPLE_RELAY_BIN="$PWD/target/debug/simple-relay" cargo test --locked --target-dir target -p local-relay --test peer -- offline_entries_arrive_once_in_order_and_echo_on_reconnect relay_restarts_after_append_and_local_dials_again silent_session_expires_and_the_same_key_replaces_it retention_gap_is_durable_visible_and_delivery_resumes first_claimant_cannot_receive_the_local_relays_bytes hundred_connected_relays_keep_their_own_logs_outside_the_tree` | 6 passed |
| `SIMPLE_RELAY_BIN="$PWD/target/debug/simple-relay" cargo test --locked --target-dir target -p local-relay --test peer -- unknown_key_is_refused_before_the_peer_offer different_deliver_signature_is_refused_before_post` | 2 passed |
| `cargo test --locked -p simple-relay --example check-service --target-dir target stand_in_requires_its_session_url_and_page_origin` | 1 passed |
| `cargo test --locked -p simple-relay --lib --target-dir target contract_tests::served_ir_pins_the_surface_and_opaque_byte_types` | 1 passed |
| `cargo test --locked -p simple-relay --lib --target-dir target contract_tests::read_and_watch_report_the_first_retained_offset` | 1 passed |
| `AXON_BIN="$PWD/target/axon-build/debug/axon" cargo test --locked -p simple-relay --test axon --target-dir target axon_reads_the_same_outbox_after_a_process_restart` | 1 passed |
| `cargo build --release --locked -p simple-relay --example check-service --target-dir target` | Built |
| `target/release/examples/check-service` | Exited 1 with “check-service requires a debug build” before binding |
| `cargo fmt -p simple-relay -p local-relay -- --check`, `rustfmt --edition 2024 --check local-relay/tests/support/registration.rs`, `git diff --check` | Passed |

## Dependency notes

The run used RELAY-4 revision `957549ad5fd8`, the Plexus TypeScript runtime at `93f0214cae8a`, and plexus-ui at `c0a8f2178849`. The LMLS library exports its service and keeps the registration verifier private. The local relay compiles the upstream verifier source by path. The browser uses the public Wasm snapshot and restore methods because the RELAY-4 IndexedDB adapter has no hook to add a message to its state transaction.

The generated TypeScript runtime represents wire integers as JavaScript numbers during encoding and decoding. Offsets are exact through `Number.MAX_SAFE_INTEGER`. Hardware attestation follows the LMLS verifier's configured policy. This run exercised a virtual authenticator.
