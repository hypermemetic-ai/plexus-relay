# simple-relay

A standalone Plexus service that keeps two ordered logs of opaque bytes per accepted destination. `send` appends to the inbox, toward the destination. The person's `outbox[user=…,destination=…]` child reads the other direction. It can replay and follow entries while the destination is offline. This build provides the `SimpleInbox` interface for a future local relay. The standalone service mounts the relay at `simple_relay` in the application tree. Plexus names the generated relay interface `simple-relay`.

## Axon walkthrough

Run these commands in `simple-relay/` with the supplied Plexus checkouts beside it. Build the LLINK-9 version of Axon for its keyed-child syntax.

```sh
cargo build --locked --target-dir target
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
target/debug/simple-relay --data "$demo/data" --wss 127.0.0.1:0 \
  --key-file "$demo/relay.key" --allow-key "$person" > "$demo/url" &
relay_pid=$!
while [ ! -s "$demo/url" ] && kill -0 "$relay_pid" 2>/dev/null; do sleep 0.1; done
url=$(cat "$demo/url")
relay() {
  target/axon-build/debug/axon -j --key-file "$demo/alice.key" \
    --server-key "$(cat "$demo/relay.pub")" "$url" simple_relay "$@"
}
```

Accept the laptop's public identity, list or search your destinations, then send one opaque file twice. Both sends return inbox offset `1` in this fresh database.

```sh
relay accept --name laptop --key "$(cat "$demo/laptop.pub")"
relay destinations --limit 10
relay find --user "$person" --destination laptop --limit 10
head -c 128 /dev/urandom > "$demo/message.bin"
relay send --destination laptop --sealed "@$demo/message.bin"
relay send --destination laptop --sealed "@$demo/message.bin"
```

Read the outbox from the beginning. It starts empty because the two sends went toward the laptop. `watch` first emits stored entries and then waits for further appends. Press Ctrl-C to stop following.

```sh
outbox="outbox[user=$person,destination=laptop]"
relay "$outbox" read --after 0 --limit 10
relay "$outbox" watch --after 0
relay forget --name laptop
kill "$relay_pid"
wait "$relay_pid" || [ "$?" -eq 143 ]
```

To exercise a populated outbox, run the restart test. It accepts a destination over pinned TLS, writes three random messages using the Rust store, reads them through Axon, kills the service, and reads them again from the restarted service. It compares every byte, offset and timestamp, checks an intermediate read cursor, and prints the first entry Axon received. It then opens a watch, verifies replay, and checks that a fourth commit arrives on the same stream before cancellation. The store fixture supplies the destination's writes until RELAY-3 adds delivery.

```sh
cargo test --locked --target-dir target --test axon \
  axon_reads_the_same_outbox_after_a_process_restart -- --exact --nocapture
```

## Storage and cursors

The standalone service requires `--data DIR` or `PLEXUS_DATA` and keeps `DIR/relay.db` across process restarts. It opens SQLite through `plexus::Store` with WAL and full synchronous commits. The authenticated TLS principal identifies the person. Only that person's destinations appear in discovery or open as children. `accept` takes the public TLS principal the destination must prove in the later connection phase.

Each inbox and outbox assigns dense offsets beginning at one and commits an append before returning the offset. Bytes on the wire use padded standard base64. The message limit is **1 MiB**. Each log retains the latest **16 MiB** of payloads for up to **7 days**. The store checks age on reads and appends, and the service sweeps idle logs every minute. It retains SHA-256 digest and offset receipts until the destination is forgotten, so an identical resend returns its original offset even after the payload expires. These receipts can continue to grow. Forgetting a destination deletes its admission, both logs and their receipts.

`read` and `watch` take the last offset already seen. Use `0` to begin. A read page contains `items` and, when more entries remain, a `next` offset to pass as `after`. An entry has `offset`, `at` (Unix seconds) and `sealed`. A reader opening behind retention receives the `gap` error with the first available offset. Resume with `after = first - 1`. When all entries have expired, `first` is the next offset to be assigned. An open watch overtaken by retention continues at the first surviving offset. The jump between delivered offsets identifies the gap.

`destinations` and `find` page in destination-name order. Pass the returned `next` string unchanged as the next `--after`. Each search key is optional and matches exactly. Page sizes are bounded to 1–100 items. An outbox read page also caps its payloads at 8 MiB. When the byte limit shortens a page, continue from its returned offset.
