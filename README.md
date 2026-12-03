# simple-relay

A standalone Plexus service that keeps two ordered logs of opaque bytes per accepted destination. `send` appends to the inbox, toward the destination. The person's `outbox[user=…,destination=…]` child reads the other direction. It can replay and follow entries while the destination is offline. The `local-relay` program dials a separate pinned TLS listener, serves `SimpleInbox` on that connection, and posts each received message back through its private Echo activation. The standalone service mounts the relay at `simple_relay` in the application tree. Plexus names the generated relay interface `simple-relay`.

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

Accept the laptop while it is off. Send three distinct files and retry the first. Axon should print offsets `1`, `2`, `3`, then `1`. The destination lists as disconnected.

```sh
relay accept --name laptop --key "$(cat "$demo/laptop.pub")"
relay find --user "$person" --destination laptop --limit 10
for n in 1 2 3; do
  head -c 128 /dev/urandom > "$demo/message-$n.bin"
  relay send --destination laptop --sealed "@$demo/message-$n.bin"
done
relay send --destination laptop --sealed "@$demo/message-1.bin"
```

Start the laptop with its own key and store, the relay's public pin, and the person and name it expects. Watch its outbox from offset zero. Echo posts the same three payloads in order. Press Ctrl-C after the third entry.

```sh
target/debug/local-relay --data "$demo/laptop-data" --key-file "$demo/laptop.key" \
  --server-key "$(cat "$demo/relay.pub")" --user "$person" --destination laptop \
  --url "$door" > "$demo/laptop.log" 2>&1 &
local_pid=$!
outbox="outbox[user=$person,destination=laptop]"
relay "$outbox" watch --after 0
```

Read those entries again after stopping the laptop. This verifies each offset and decodes the bytes Axon read for comparison with the files originally sent.

```sh
kill "$local_pid"
wait "$local_pid" || [ "$?" -eq 143 ]
relay "$outbox" read --after 0 --limit 10 > "$demo/read.json"
python3 - "$demo" <<'CHECK'
import base64, json, pathlib, sys
demo = pathlib.Path(sys.argv[1])
rows = json.loads((demo / "read.json").read_text())["items"]
assert [row["offset"] for row in rows] == [1, 2, 3]
for row in rows:
    assert base64.b64decode(row["sealed"]) == (demo / f"message-{row['offset']}.bin").read_bytes()
CHECK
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
