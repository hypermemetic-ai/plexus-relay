# simple-relay

A standalone Plexus service keeps an inbox and an outbox of opaque bytes for each accepted destination. The machine and browser are members of an MLS group. The local relay serves `SimpleInbox` over a mutually pinned TLS connection, opens incoming private messages and returns a freshly sealed Echo reply. The application's public tree mounts the relay at `simple_relay`. Plexus names the generated interface `simple-relay`.

## Try pairing and Echo

From this checkout run the owner check. It builds both programs and the generated browser client and exercises them in headless Chromium with a virtual authenticator. The bare localhost document is the test fixture. The test sign-in is confined to a debug example.

```sh
./check/run.sh
```

See [the verification record and prerequisites](check/README.md) for the commands, evidence and scope of the check.

For a local device, build and issue its first invitation on the machine. Choose the localhost origin that will host the browser module. Omitting `--origin` selects `http://localhost:43117`.

```sh
cargo build --locked --target-dir target --workspace
target/debug/relay pair --name laptop --origin http://localhost:43117
```

Paste the printed string directly into the enrolling client. The string expires after five minutes. Before enrollment, running the command again rotates the secret. The token carries the public TLS principal, MLS signing key and fingerprint, destination group, origin and one-time secret. By default the local relay keeps a private directory per destination under `~/.local/share/simple-relay`. Both commands accept the same `--data DIR` and `--key-file FILE` overrides.

Start the daemon using the service's public TLS pin, the signed-in person's principal, and the service's private door address. These three parameters are provisioned separately from the invitation.

```sh
target/debug/relay --destination laptop --server-key "$service_pin" --user "$person" --url "$door"
```

The headless module exports `openDevice(connection, user, destination)`. Its `pair` method accepts the printed string, runs WebAuthn registration, and checks the Welcome's signer. `send(text)` seals a message. Iterate `follow(signal)` for opened replies and use `history()` after a reload. If a send acknowledgment is lost, `flush()` retries its saved ciphertext. After an interrupted pairing, `resumePair()` can recover a posted Welcome using the saved pins. A message record includes the ciphertext, opened text, user, destination, direction, offset, byte count and visible MLS header fields. The service supplies a timestamp for outbox entries. Inbox sends return only the offset, so their record carries `at: null`.

The module builds its client from the mounted application's relay and outbox IR and scopes the generated client to the supplied connection through plexus-ui's `mountNative`. Browser storage uses non-extractable Web Crypto keys with a second wrapping key in OPFS. The MLS snapshot, cursor and encrypted opened text commit in the same strict IndexedDB transaction. Keep the full browser profile and the machine's private store under the owner's control.

## Axon walkthrough

Run these commands in `simple-relay/` with the supplied Plexus checkouts beside it. Build the LLINK-9 version of Axon for its keyed-child syntax.

```sh
cargo build --locked --workspace --target-dir target
cargo build --locked --manifest-path ../../LLINK-9-work/axon/Cargo.toml \
  --bin axon --target-dir target/axon-build
```

This Bash example creates disposable Ed25519 identities for the service, a person, and their laptop. Each `.key` file holds a private 32-byte seed. Each `.pub` file holds its public TLS principal. Run the following blocks in the same shell.

```sh
umask 077
demo=$(mktemp -d "$PWD/target/demo.XXXXXXXX")
export XDG_CACHE_HOME="$demo/cache"
for name in relay alice laptop; do
  openssl genpkey -algorithm ED25519 -out "$demo/$name.pem"
  openssl pkey -in "$demo/$name.pem" -outform DER | tail -c 32 > "$demo/$name.key"
  { printf 'key:'; openssl pkey -in "$demo/$name.pem" -pubout -outform DER |
    tail -c 32 | xxd -p -c 32; } > "$demo/$name.pub"
done
person=$(cat "$demo/alice.pub")
SIMPLE_RELAY_DOOR=127.0.0.1:0 target/debug/simple-relay --data "$demo/data" --wss 127.0.0.1:0 \
  --key-file "$demo/relay.key" --allow-key "$person" > "$demo/url" 2> "$demo/service.log" &
relay_pid=$!
while [ ! -s "$demo/url" ] || ! grep -q '^local relay door ' "$demo/service.log"; do
  kill -0 "$relay_pid" 2>/dev/null || break
  sleep 0.1
done
url=$(cat "$demo/url")
door=$(sed -n 's/^local relay door //p' "$demo/service.log")
relay() {
  target/axon-build/debug/axon -j --key-file "$demo/alice.key" \
    --server-key "$(cat "$demo/relay.pub")" "$url" simple_relay "$@"
}
```

To inspect the store independently, accept a disposable offline destination. Send three distinct files and retry the first. Axon should print offsets `1`, `2`, `3`, then `1`. The destination lists as disconnected.

```sh
relay accept --name laptop --key "$(cat "$demo/laptop.pub")"
relay find --user "$person" --destination laptop --limit 10
for n in 1 2 3; do
  head -c 128 /dev/urandom > "$demo/message-$n.bin"
  relay send --destination laptop --sealed "@$demo/message-$n.bin"
done
relay send --destination laptop --sealed "@$demo/message-1.bin"
```

The files in this store-only example are arbitrary opaque bytes. To inspect an enrolled destination's sealed replies through the same service interface, use its outbox and read from offset zero. Axon answers with the stored offsets, timestamps and base64 ciphertext.

```sh
outbox="outbox[user=$person,destination=laptop]"
relay "$outbox" read --after 0 --limit 10
relay forget --name laptop
kill "$relay_pid"
wait "$relay_pid" || [ "$?" -eq 143 ]
```

## Peer sessions and recovery

Set `SIMPLE_RELAY_DOOR` to the listener's IP and port to enable dial-in alongside the public `--wss` listener. Both use the service identity from `--key-file`. Use a fixed door port for automatic reconnects across service restarts. The door reads accepted keys from `relay.db` at every TLS handshake. Its peer offer includes a SHA-256 digest binding the accepting person's principal and destination name. The laptop checks that binding against its own configuration before exchanging calls. A first claimant who learns the laptop's public key can reserve it and block its owner until the reservation is removed. The laptop refuses that claimant's binding.

The service checks the offered `SimpleInbox` hash, replaces any older session of the same key and calls the local relay as the service's own TLS principal. The callback takes only bytes. Each post checks the live session and appends under the immutable admission that opened it. Forgetting the destination closes the session. Public discovery reports `connected`. The application's tree contains only `simple_relay` and its outbox child.

At connection, `position(admission)` selects the cursor for this lifetime of the destination. The service calls `deliver` for one offset at a time and advances only on the expected acknowledgement. While idle it probes position after **1 second**. A position, gap or delivery call has **5 seconds** to answer, so an unresponsive local relay shows as disconnected within **6 seconds** under normal scheduling. The local relay retries connections with backoff capped at 5 seconds.

If retention has advanced past the local cursor, the service persists the last missing range in `destinations` and `find` as `last-gap`. Offsets `after + 1` through `first - 1` have been lost. The local relay records the gap and advances to `first - 1` in one transaction, prints the loss to stderr, and resumes at `first`. Its gap history is available with `SELECT admission, missing_from, first FROM gaps ORDER BY admission, missing_from` in `local.db`.

On the laptop, `--data DIR` holds `DIR/local.db`. The database is bound to the relay and local keys, person and destination. Each received entry, its offset, and the work owed by Echo are committed together. Echo posts pending entries in order on that admission's connection. If it loses the reply, repeating the post gets the original outbox offset. A forgotten and reaccepted destination starts a new log.

## Storage and cursors

The standalone service requires `--data DIR` or `PLEXUS_DATA` and keeps `DIR/relay.db` across process restarts. It opens SQLite through `plexus::Store` with WAL and full synchronous commits. The authenticated TLS principal identifies the person. Only that person's destinations appear in discovery or open as children. `accept` takes the public TLS principal the destination must prove on the door.

Each inbox and outbox assigns dense offsets beginning at one and commits an append before returning the offset. Bytes on the wire use padded standard base64. The message limit is **1 MiB**. Each log retains the latest **16 MiB** of payloads for up to **7 days**. The store checks age on reads and appends, and the service sweeps idle logs every minute. It retains SHA-256 digest and offset receipts until the destination is forgotten, so an identical resend returns its original offset even after the payload expires. These receipts can continue to grow. Forgetting a destination deletes its admission, both logs and their receipts.

`read` and `watch` take the last offset already seen. Use `0` to begin. A read page contains `items` and, when more entries remain, a `next` offset to pass as `after`. An entry has `offset`, `at` (Unix seconds) and `sealed`. A reader opening behind retention receives the `gap` error with the first available offset. Resume with `after = first - 1`. When all entries have expired, `first` is the next offset to be assigned. An open watch overtaken by retention continues at the first surviving offset. The jump between delivered offsets identifies the gap.

`destinations` and `find` page in destination-name order. Pass the returned `next` string unchanged as the next `--after`. Each search key is optional and matches exactly. Page sizes are bounded to 1–100 items. An outbox read page also caps its payloads at 8 MiB. When the byte limit shortens a page, continue from its returned offset.
