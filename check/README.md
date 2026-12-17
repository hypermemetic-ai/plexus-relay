# Check the loopback relay

Run `./check/run.sh` from this checkout with Node 24, Chromium, the Rust wasm32-unknown-unknown target and the sibling worktrees required by `browser/build.sh`. The browser lockfile pins Playwright Core. Set `PLAYWRIGHT_MODULE` to use an alternative installed Playwright module. Set `CHROMIUM` to the headless Chromium executable to select a specific installation. The script builds the binaries, generates the client, tests the renamed method and runs Chromium on a bare localhost document. It creates a disposable private directory for each scenario.

The service admits a single test person on a loopback WebSocket. Each application payload crosses the generated client, the actual service store, and the local relay's private peer connection. The checker compares both captures of each directional transfer with the bytes of the corresponding database entry. It reads the SQLite files (including WAL sidecars), service stderr including the fixture’s verbose RPC request log, and all Plexus frames captured on both channels after transport decoding. It searches each for twenty unpredictable marks sent by the browser and returned by Echo, in raw, hex, base64 and base64url forms. It also searches for the pairing secret. The deliberate clear control goes through the generated client on the same connection and has to be visible in all three sets of evidence.

The non-member gets the whole service database, log, frames, and service TLS seed. The check also supplies the genuine public group ID, MLS public key and fingerprint. It tests candidate pairing keys against the enrollment and uses an independent same-ID MLS group for the private messages. It verifies that its own control message opens successfully. The record below describes a finite run against this build. Traffic reveals the person, destination, direction, times, offsets, message sizes and visible MLS headers. The test trusts the client served to the browser, the local machine and the authenticator implementation. It does not cover a maliciously replaced browser bundle, stolen endpoint state, side channels or deployed sign-in.

## Run record, 2026-12-03

From `plexus-relay/` with Node 24.20.0, Playwright 1.62.1 and headless Chromium 151.0.7922.34, using Chromium's virtual CTAP2 authenticator with user verification enabled. The command exited 0.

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

## Sealed Plexus channel

The channel check uses the debug service, the `relay` executable, and a paired headless Chromium page. After building with `./check/run.sh`, run it separately with `node --test check/channel.test.mjs`. On 2026-12-03 all seven channel tests passed alongside the 14 existing checks, the two-tab prototype check and both generated-client contract checks.

| Scenario | Observation |
| --- | --- |
| Call and stream | Four ordered count items matched four distinct encrypted outbox entries by offset and ciphertext. Neither the inner method names, interface hash, caller identity nor marked text appeared in the service database, log or captured frames. The deliberate clear control appeared in all three. |
| Stalled reader and cancel | After the page took one item, at most three had been produced. The local event log and outbox then stopped growing. Returning the iterator dropped the native stream and another call succeeded. |
| Machine restart | The fixture used SIGKILL with a count stream open, then posted a call while the machine was off. Both calls ended unknown. The native event log showed one stream invocation and no invocation of the queued call. |
| Retention | The page held an outbox fragment, checked that writes stopped, and then read all 18 ordered items of over 1 MiB each. Earlier entries were actually evicted and the retained log stayed within 16 MiB. |
| Other input and replay | Clear input and an old MLS entry placed at fresh inbox offsets opened no call. A replay in the outbox ended the interrupted call unknown and a fresh channel continued past its offset. |

The benchmark runs one warm-up and 25 sequential short `echo.say` calls in Chromium 151.0.7922.34 over loopback. It measures from the generated client invocation through the decoded reply, with actual durable commits, verbose service capture and debug-only local invocation tracing enabled. This run measured **87.4 ms median**, **112.1 ms p95**, and **10.72 calls/s** over **2,331.2 ms**. Pairing and channel setup precede the timed interval.

## Shared terminal

`node --test check/terminal.test.mjs` exercises the generated Dispatch client over a paired Chromium session. The fixture writes a Python stand-in into a temporary directory and lists its absolute path and one project directory in the machine's launch policy. It requires Python 3 at `/usr/bin/python3`.

The first test runs the stand-in through `relay run`, writes from the owner's terminal before opening the page, and checks the current screen. The page then sends 72 writes during 224 lines of PTY output. The check compares all live bytes with the local terminal and replays the same bytes from the page's saved offset.

The second test rejects an unknown program, the executable path as a program name, and unlisted folders reached through a symlink or `..`. It starts the listed program through the page and joins with `relay join`. It changes the device to watch-only while the stream is open, checks that new output arrives and input is refused, then removes the device. The local terminal continues to receive and type. The child's input transcript and the interrupted browser stream verify which messages reached each endpoint.

## Channel throughput and latency

On 2026-12-03 the original RELAY-10 terminal check took 41.29 s before editing the channel. That check includes a live flood, 72 writes and a replay. The table compares revision `b142f48` with the windowed channel on the same Ryzen 9 5900X, using Node 24.20.0, Playwright 1.62.1, Chromium 151.0.7922.34 and the debug service with its usual capture enabled.

| Measured interval | Before | After |
| --- | ---: | ---: |
| RELAY-10 live flood, from the owner's command to the page seeing the completion marker | 21,660 ms | 1,141 ms |
| RELAY-10 replay from the saved screen offset | 20,243 ms | 399 ms |
| RELAY-10 live through verified replay, including transition | 41,949 ms | 1,567 ms |
| Service DB/WAL syncs during that interval, count / time in syscall | 3,035 / 3,554 ms | 129 / 125 ms |
| Local DB/WAL syncs during that interval, count / time in syscall | 3,140 / 3,276 ms | 129 / 111 ms |
| 2,000 ordered lines visible on the paired page | 2,611.9 ms | 233.1 ms |
| Keystroke to visible child response, p95 of 20 probes | 2,623.6 ms | 168.4 ms |
| Time in the child's single PTY write for those 2,000 lines | 20 ms | 18 ms |
| Ordered stream items/s with 50 ms added each way | 4.4 | 623.7 |
| Isolated delayed `echo.say`, upper median of ten calls | 278.1 ms | 148.2 ms |

For the DB/WAL rows, a libc timing wrapper recorded real `fsync` and `fdatasync` calls on the service and daemon separately. The original and revised builds ran the same terminal assertions. A separate Chromium profile timed the browser's state operations from flood through replay. Originally it made 5,942 `DeviceStore.run` calls totaling 23.35 s, including lock waits, OPFS, Web Crypto, IndexedDB and Wasm. Strict write transactions accounted for 2,972 commits and 1.24 s. MLS restore, open, seal and snapshot together took 1.96 s. In the revised run, 93 strict writes took 0.20 s, and `DeviceStore.run` totaled 1.66 s. These timings can overlap across operations and processes.

The 2,000-line test disables terminal echo and checks every numbered line and each matching child response. The page types once per 100 lines as it reads the flood. The first windowed implementation took 614.4 ms for the output but 406.6 ms for typing p95. A trace showed the initial three one-item credit round trips each taking about 80 ms. Prefetching after the first consumed terminal record removed those waits. Three consecutive runs displayed all lines in 205.5–221.7 ms with typing p95 of 165.9–179.1 ms. A later single-machine run missed the typing target at 662.3 ms p95 with 789.7 ms to display the flood and 106 ms in the child write. The next three runs measured 137.6–182.8 ms p95 and 223.8–238.5 ms for the flood. These wall-clock thresholds are sensitive to scheduling and disk contention.

In review on the same day, five runs on a quiet machine all passed, with typing p95 of 150.4–201.6 ms. Five runs with one CPU spinner per hardware thread (24) all missed the 250 ms target, with typing p95 of 403.7–559.6 ms. All five still displayed the 2,000 lines in order, in 653.3–822.8 ms.

The slow-line test adds 50 ms to each outer WebSocket message independently in each direction, allowing propagation to overlap. It validates ordered items for at least four seconds after warm-up.

The paused-page tests compare the sizes of actual MLS seals with the service's SQLite rows. Sixteen small entries filled the entry window at 958 channel bytes (3,534 bytes of ciphertext). A fragmented 6 MiB call filled all 4,194,304 channel bytes across five entries (4,195,134 bytes of ciphertext). The log stayed stationary until the reader resumed, then the replies were verified in full. A separate test lets the page continue opening entries but stops its application iterator after eight items. The native source stops at 260 produced items until the application reads again.

Run the focused checks individually after building the daemon and browser. They also run at the end of `check/run.sh`.

```sh
TMPDIR="$PWD/target" node --test check/terminal-performance.test.mjs
TMPDIR="$PWD/target" node --test check/channel-performance.test.mjs
```

The final channel and terminal regression files passed all seven and both tests respectively. The unmodified replay-injection test hit SQLite's writer lock once while installing its fixture trigger during a parallel run. It subsequently passed five isolated runs and the complete channel check. Both mixed-version pairings also passed the terminal access and removal check. The browser build applies the credit hook to its own copy of the pinned TypeScript runtime. A future upstream per-stream credit option could replace that patch. These results used the existing locus and Rust Plexus implementations.

### Replaying the WAL profile on Linux

After `./check/run.sh` builds the browser and binaries, run `node check/profile-terminal.mjs`. This compiles the RELAY-12 timing wrapper with `cc` in a temporary directory under `target`. It runs the original paired PTY assertions and prints three JSON records. Compare `total` for the whole interval including the transition to replay. Each role reports the number of real syncs and the sum of their durations in milliseconds. Service and local timings may overlap.

### Commands for this measurement

Run from `plexus-relay/`. The `target/` profile scripts were disposable instrumented copies of the test and its fixture. The acceptance and regression tests in `check/` run directly from the checkout.

| Command | Observed result |
| --- | --- |
| `TMPDIR="$PWD/target" node --test --test-name-pattern='late paired' check/terminal.test.mjs` | Original check passed in 41.29 s |
| `TMPDIR="$PWD/target" node --test --test-name-pattern='late paired' target/profile-terminal.test.mjs` | Browser store/MLS profiles passed before and after |
| `TMPDIR="$PWD/target" node --test target/terminal-performance.test.mjs` | Original build failed typing p95 at 2,623.6 ms |
| `TMPDIR="$PWD/target" node --test target/slow-before.test.mjs` | Original build failed throughput at 4.4 frames/s |
| `cargo build --locked --target-dir target -p simple-relay -p local-relay` and `cargo build --locked --target-dir target --example check-service` | Both crates and the fixture built |
| `npm --prefix browser run build` and `npm --prefix browser run test:contract` | Browser built, both generated-client contracts passed |
| `cargo test --locked --target-dir target -p plexus-locus --lib -- channel::tests device_access::tests` | Eight passed |
| `TMPDIR="$PWD/target" cargo test --locked --target-dir target -p plexus-locus --test terminal` | Both passed |
| `TMPDIR="$PWD/target" node --test check/channel.test.mjs` | Seven passed on the final run. Sequential calls measured 49.1 ms median and 51.7 ms p95 |
| `TMPDIR="$PWD/target" node --test --test-name-pattern="unsealed input" check/channel.test.mjs` | Five consecutive isolated passes |
| `TMPDIR="$PWD/target" node --test check/terminal.test.mjs` | Both passed |
| `TMPDIR="$PWD/target" node --test --test-name-pattern='aborted open\|lost send reply\|transfers its outbox reader' check/relay.test.mjs check/prototype.test.mjs` | Three passed |
| `TMPDIR="$PWD/target" node --test check/channel-performance.test.mjs` | Five passed. An earlier test snapshot raced the durable append. The final test waits for saturation and verifies every ciphertext size against SQLite |
| `TMPDIR="$PWD/target" node --test check/terminal-performance.test.mjs` | Final run passed. The repeat measurements and misses appear above |
| `cargo fmt -p plexus-relay -- --check`, `cargo fmt --manifest-path ../plexus-locus/Cargo.toml -p plexus-locus -- --check` and `git diff --check` | Both passed |

For the additional SQLite profile, the scratch directory used `prof="$PWD/target/sqlite-profile"` and `base="$prof/old/w/simple-relay"`. These commands built the original sources and executed both profiles. Both terminal runs passed their assertions.

```sh
git archive b142f48 | tar -x -C "$base"
CARGO_BUILD_BUILD_DIR="$prof/obj" cargo build --locked --offline --manifest-path "$base/Cargo.toml" --target-dir "$base/target" -p plexus-locus --bin relay
browser/node_modules/.bin/tsc -p "$base/browser/tsconfig.json"
cc -Wall -Wextra -O2 -fPIC -shared -o "$prof/sync.so" "$prof/sync.c" -ldl
bash "$prof/run.sh"
python3 target/sqlite-profile/report.py
```

## Native build and regression checks

All commands below ran from `plexus-relay/` on 2026-12-03.

| Command | Result |
| --- | --- |
| `cargo build --locked --target-dir target -p simple-relay -p local-relay` | Both crates built |
| `cargo test --locked --target-dir target -p plexus-locus --test pair_command pair_command_prints_one_invitation_and_rotates_only_its_secret` | 1 passed |
| `cargo test --locked --target-dir target -p plexus-locus --lib pairing::tests` | 2 passed, including a wrong challenge and a fresh enrollment using a spent secret |
| `cargo test --locked --target-dir target -p plexus-locus --lib -- reopened_store_scopes_cursors_gaps_and_pending_echoes_to_the_admission a_lost_post_answer_is_retried_after_reopening_without_a_second_outbox_entry` | 2 passed |
| `SIMPLE_RELAY_BIN="$PWD/target/debug/simple-relay" cargo test --locked --target-dir target -p plexus-locus --test peer -- offline_entries_arrive_once_in_order_and_echo_on_reconnect relay_restarts_after_append_and_local_dials_again silent_session_expires_and_the_same_key_replaces_it retention_gap_is_durable_visible_and_delivery_resumes first_claimant_cannot_receive_the_local_relays_bytes hundred_connected_relays_keep_their_own_logs_outside_the_tree` | 6 passed |
| `SIMPLE_RELAY_BIN="$PWD/target/debug/simple-relay" cargo test --locked --target-dir target -p plexus-locus --test peer -- unknown_key_is_refused_before_the_peer_offer different_deliver_signature_is_refused_before_post` | 2 passed |
| `cargo test --locked -p simple-relay --example check-service --target-dir target stand_in_requires_its_session_url_and_page_origin` | 1 passed |
| `cargo test --locked -p simple-relay --lib --target-dir target contract_tests::served_ir_pins_the_surface_and_opaque_byte_types` | 1 passed |
| `cargo test --locked -p simple-relay --lib --target-dir target contract_tests::read_and_watch_report_the_first_retained_offset` | 1 passed |
| `AXON_BIN="$PWD/target/axon-build/debug/axon" cargo test --locked -p simple-relay --test axon --target-dir target axon_reads_the_same_outbox_after_a_process_restart` | 1 passed |
| `cargo build --release --locked -p simple-relay --example check-service --target-dir target` | Built |
| `target/release/examples/check-service` | Exited 1 with “check-service requires a debug build” before binding |
| `cargo fmt -p plexus-relay -- --check`, `cargo fmt --manifest-path ../plexus-locus/Cargo.toml -p plexus-locus -- --check`, `rustfmt --edition 2024 --check locus/tests/support/registration.rs`, `git diff --check` | Passed |

## Dependency notes

The run used RELAY-4 revision `957549ad5fd8`, the Plexus TypeScript runtime at `93f0214cae8a`, and plexus-ui at `c0a8f2178849`. The LMLS library exports its service and keeps the registration verifier private. The local relay compiles the upstream verifier source by path. The browser uses the public Wasm snapshot and restore methods because the RELAY-4 IndexedDB adapter has no hook to add a message to its state transaction.

The generated TypeScript runtime represents wire integers as JavaScript numbers during encoding and decoding. Offsets are exact through `Number.MAX_SAFE_INTEGER`. Hardware attestation follows the LMLS verifier's configured policy. This run exercised a virtual authenticator.

## A further device joins (PASSKEY-4)

`node --test check/join.test.mjs` (run by `./check/run.sh` after the channel check) pairs a first Chromium page on the new request (`RLP2`, its registration over `challenge("machine-pair", …)`), then:

| Scenario | Observation |
| --- | --- |
| A second browser | `relay card` and the paired page's `device.card()` print the same card. The first page's passkey is copied into a second page's virtual authenticator (as a synced passkey or a moved security key would be). The second page joins with the card and one assertion; both pages open the next Echo reply and the second page's history holds nothing sent before it joined. The relay then copies the first page's sealed inbox entry into the outbox (PASSKEY-6): the second page opens it, sees the first page's key as its sender, not the card's MLS key, and drops it; the first page cannot open its own; both count one in `device.dropped()` and show the machine's replies and nothing else. Both call `echo.say` at once and each is answered its own `key:`; `relay devices` lists both; `relay remove` ends the second page's session while the first keeps calling. |
| The relay stands in as the machine | With the machine stopped, a challenge the relay signs with a key of its own is refused before any touch. For a third page the machine's real challenge is answered, the machine is stopped before the join reaches it, and a Welcome from a group the relay made for that page's key package is refused. |
| An earlier page's request | A request of the earlier version (`RLP1`) left in a page's store is answered `RLR1 \|\| SHA-256(request)`; the page drops it with `PairingOutdated` and pairs again on the same invitation. |
| The first pairing, confirmed | The machine started `--confirm` prints the fingerprint the page's `pair(token, signal, shown)` callback receives; nothing is added until `y` is typed on the machine's stdin. |

The relay's appends in the second case write `receipts` and `entries` as the service's store does, so the service's next append takes the following offset.
