# plexus-relay

## Build boundaries

| Entry point | Workspace | Output |
| --- | --- | --- |
| Delivery server | `Cargo.toml` | `simple-relay` |
| Computer runtime | `../plexus-locus/Cargo.toml` (formerly `local-relay/`) | `locus` |
| Desktop service | `../plexus-desktop/` | library |
| Agent service | sibling `plexus-dispatch/` | `plexus-dispatch` |

Each workspace has its own lockfile. The host links the client of the relay crate with default features disabled. Its integration tests use the server as a development dependency. The browser contract check builds both workspaces.

```sh
cargo build --locked --bin simple-relay
cargo build --locked --manifest-path ../plexus-locus/Cargo.toml --bin locus
check/build-boundaries
```

Preserve the existing computer directory and service origin during upgrades. The matched App2 client calls `dispatch.*`. Roll back both sides together.

A standalone Plexus service keeps an inbox and an outbox of opaque bytes for each accepted destination. The machine and browser are members of an MLS group. The locus serves `SimpleInbox` over a mutually pinned TLS connection, opens incoming private messages and serves a second Plexus connection to its paired browser. The application's public tree mounts the relay at `simple_relay`. Plexus names the generated interface `simple-relay`.

## What runs where

```
browser ↔ relay (sealed messages) ↔ locus (computer)
                                    ├─ Dispatch → Codex or Claude
                                    ├─ desktop
                                    └─ additional Plexus services
```

Install the locus on the computer. The `plexus-locus` package builds `locus` and the compatibility commands `relay` and `local-relay`. They share keys, pairing state and configuration.

Build beside the `plexus-dispatch` checkout, which provides the `plexus-dispatch` crate.
Locus mounts Dispatch on the owner, paired and group connections. They share
a session registry. Each connection retains its own access checks.
Writers call `dispatch.catalog` with a listed program and folder, then
`dispatch.start` with optional model, effort and mode choices. Use
`dispatch.send` for a prompt or interrupt. Start with `dispatch.messages`
for the newest page of a specific session and follow `dispatch.events`
from that page's cursor. Pass the last applied offset to reconnect. Use
`dispatch.watch` for terminal output and `dispatch.write` for individual
terminal keys.

The machine-key owner listener can read native harness history. An App2
connection needs terminal read and a current signed `harness_history`
decision for the owner of the group and registered computer. The private
access response advertises this as `canReadHistory`. A read-only owner needs
an explicit `terminal.history` grant. Existing owner-writers keep access
until a history policy is set. Setting that policy retires earlier sessions.
Input, continuation and replication require separate write access.

App2 calls `dispatch.history` on each reachable authorized computer, then
`dispatch.conversation` with a reference from that list. Reading starts
no process. Only an explicit `dispatch.adopt` can continue an eligible
native session. `dispatch.threads` and `dispatch.thread` expose the local
fragments of a durable conversation. The browser merges permitted sources
and carries signed assignment receipts between computers. A peer's copy
grants no access to the original text, terminal or execution authority.
The issuer signs `computer_peers` separately from `provider_peers`. A
registration change retires dependent sessions.

Use [Dispatch's conversation protocol](../plexus-dispatch/README.md#continuing-a-conversation-across-computers)
for a reviewed handoff. Assign and submit on the selected session, then
query `dispatch.delivery` there if the acknowledgement is lost. Keep
uncertain drafts on that destination. An offline computer's history needs
that computer to reconnect before App2 can read it.

The owner CLI checks the Dispatch interface hash at connection time.
Paired browsers use the Echo handshake and bind the generated terminal
client at `dispatch._hash`. The browser build exports the paired activation
IR with `echo-ir` and runs `plexus-gen ts` to generate `DispatchClient`.
`Terminals` extends it with terminal follow and reconnect behavior.
Upgrade the daemon and clients together.

The optional [managed provider setup](../plexus-locus/PROVIDERS.md) describes
the separate owner authorization, public identity pins and limits of sharing
across computers. The browser binds the generated `ProvisioningClient`
only on an eligible connection.

[plexus-desktop](../plexus-desktop/README.md) owns desktop sessions, TURN settings and transfer permissions. The locus supplies the authenticated device and its current access.

Use `Locus::with_service` to register another service locally. The controller checks the paired device at connection time. Each service must enforce its own permissions on each call. Use `Device::can_write()` for the current input permission.

## The client alone

The service is the crate's default feature `server`: the SQLite store, the door's listener, `application()` and the `simple-relay` binary. A dependent that only calls the relay takes `plexus-relay = { …, default-features = false }` and gets the interfaces, their typed clients and wire types (`simple_relay`, `outbox`, `simple_inbox`, `door::door_interface`, `door::relay_door`) with no `rusqlite`. `clients::relay(&conn)` and `clients::outbox(&conn, user, destination)` point the generated clients at the places the relay serves (`simple_relay`, and each outbox as its child), since a generated client calls `<its name>.<method>`. `client-check/` is such a dependent; `cargo test --locked -p plexus-relay-client-check` calls a running relay with it and checks its tree has no SQLite.

## Try pairing and Echo

From this checkout run the owner check. It builds both programs and the generated browser client and exercises them in headless Chromium with a virtual authenticator. The bare localhost document is the test fixture. The test sign-in is confined to a debug example.

```sh
./check/run.sh
```

See [the verification record and prerequisites](check/README.md) for the commands, evidence and scope of the check.

For a local device, build and issue its first invitation on the machine. Choose the localhost origin that will host the browser module. Omitting `--origin` selects `http://localhost:43117`.

```sh
cargo build --locked --target-dir target --workspace
cargo build --locked --manifest-path ../plexus-locus/Cargo.toml --target-dir target --bin locus
target/debug/locus pair --name laptop --origin http://localhost:43117
```

Paste the printed string directly into the enrolling client. The string expires after five minutes. Before enrollment, running the command again rotates the secret. The token carries the public TLS principal, MLS signing key and fingerprint, destination group, origin and one-time secret. Named computers use `~/.local/share/locus/computers/NAME`. A matching existing directory under `~/.local/share/simple-relay` or `~/.app2-locus` is reused in place. Ambiguous matches require an explicit data directory. Both commands accept the same `--data DIR` and `--key-file FILE` overrides.

Start the daemon using the service's public TLS pin, the signed-in person's principal, and the service's private door address. These three parameters are provisioned separately from the invitation.

```sh
target/debug/locus --destination laptop --server-key "$service_pin" --user "$person" --url "$door"
```

The headless module exports `openDevice(connection, user, destination)`. Its `pair` method accepts the printed string, runs WebAuthn registration, and checks the Welcome's signer. `send(text)` seals a message. Iterate `follow(signal)` for opened replies and use `history()` after a reload. If a send acknowledgment is lost, `flush()` retries its saved ciphertext. After an interrupted pairing, `resumePair()` can recover a posted Welcome using the saved pins. A message record includes the ciphertext, opened text, user, destination, direction, offset, byte count and visible MLS header fields. The service supplies a timestamp for outbox entries. Inbox sends return only the offset, so their record carries `at: null`.

The module builds its client from the mounted application's relay and outbox IR and scopes the generated client to the supplied connection through plexus-ui's `mountNative`. Browser storage uses non-extractable Web Crypto keys with a second wrapping key in OPFS. The MLS snapshot, cursor and encrypted opened text commit in the same strict IndexedDB transaction. Keep the full browser profile and the machine's private store under the owner's control.

## Optional first-device enrollment

The node owner can explicitly set `RELAY_FIRST_DEVICE_ORIGIN=https://desktop.example.org` to the exact HTTPS origin of a trusted client for initial registration. This delegates delivery of one initial invitation to the pinned service. Keep this unset for local enrollment with `relay pair`. A test host can opt into an exact `http://localhost:PORT` origin. Leave the variable unset to disable remote invitations.

The account service authenticates the user and supplies the stored reservation to `RelayStore::first_device(owner, name, pin)`. The connected host checks its pinned relay and refuses replacement once it has an owner. The browser calls `device.pair(invitation, signal, pin)` with the independently stored pin. It checks that pin before WebAuthn, skips duplicate reservation and signs the RLP2 pairing request. Release the matching browser and host together. An old paired directory imports automatically.

## Authorize a desktop on the node

With App2, `locus connect --name NAME --paired-desktop view` allows a
verified paired browser with a live signed desktop grant to open the
screen in one click. Use the same flag with `resume`. The control setting
also permits keyboard and pointer input when both grants allow it.
A watch-only browser and earlier unnamed first enrollments are limited
to view. Explicit local withdrawals survive restart. The raw CLI defaults
to off. New App2 installations default to view.

To remember one exception, run `locus devices --destination NAME` and
match the full public key to the browser. As the local owner use
`locus desktop KEY --destination NAME --mode remember-control` for that
key, or `remember-view` to keep it view-only. This changes the default for
one named pairing with the same passkey on this computer. Turning paired
desktop off disables remembered grants. A temporary grant, `off`, withdrawal
from the browser or device removal clears the saved choice. A current
signed grant is still required. Each video session ends within 15 minutes.
This does not change chat, group connections or agent permissions.

On the node, run `relay desktop`. If several nodes are running, select one with `relay desktop --destination NAME`. Match the device code and choose a permission. For a named, paired browser, choose **Remember view and control** to keep that choice across restarts. The local machine key authenticates this operation over the loopback listener.

- View or control grants last 15 minutes. The optional desktop admin role permits new 15-minute sessions until revoked or the node restarts.
- Revoke with the same command. Device removal also revokes access. A watch-only device cannot receive control or desktop admin.
- The MLS endpoint identifies the sender from its authenticated session. Its desktop interface reports only that device’s permission, opens a session within its grant or surrenders the grant. The forwarding service carries ciphertext. No account role, browser-supplied identifier or remote shell command can authorize the screen.

To start a provider on demand, set `RELAY_DESKTOP_PROVIDER` to the absolute path of w0vncserver in the graphical user’s node service. The node starts it after the authorized WebRTC channel connects. A private socket carries the screen and input. The provider stops with the session. The operating system can prompt for approval. A locally supplied `desktop.sock` takes precedence and its owner manages its lifetime.

### Native desktop video

The native path needs `/usr/bin/ffmpeg` with the `libvpx` VP8 encoder on the node. The provider sends raw screen rectangles on its private socket. The node keeps one current image, encodes changed images at up to 60 fps with a 4 Mbps target up to one megapixel and 6 Mbps above that size, and periodically refreshes an idle image. The browser receives an encrypted video track. Only key and pointer packets use the ordered data channel. View-only connections reject both. Closing the MLS stream, withdrawing access or closing the peer stops capture and encoding. Older clients can still request the data-only RFB protocol.

With native control the browser uses its local pointer. The host requests separate cursor updates from RFB so video can omit the delayed copy. A provider that permanently embeds its cursor can still show both. View-only streams keep the host cursor.

A client that implements `session.openView` can share the native track
between authorized tabs for one browser pairing. The host still has one
encrypted WebRTC session. `browser/tabs.js` uses a private port per view
with at most one unacknowledged image per port. The sending end rejects
input from passive views and releases held inputs when a view leaves.
The embedding app owns tab admission, the overall expiry and any
handoff. A new source must open a fresh, authorized host session.

For a local diagnostic run, set `RELAY_DESKTOP_STATS=1` in the node environment before starting the test host. Summary lines show bytes, write counts, total and maximum elapsed microseconds per operation over each active window and at disconnect. The native stages are `input_write`, `capture` (count of local updates and time waiting for each, including idle time), `vp8_encode` (including transfer to FFmpeg) and `video_send` (delivery to the local WebRTC stack). The previous path records `screen_enqueue` and `rfb_write`. These are local timings. They omit key values, pointer positions, peer addresses and screen data.

Run `node --test check/desktop.test.mjs` after building the browser and the check-service, relay and check-turn binaries as in `check/run.sh`. The fixture sends a known input to a synthetic screen, then waits for its matching colour in Chromium. It tests direct and forced TURN routes, guards against an unrelated early redraw and exercises revocation for both protocols.

## Call the machine from the paired page

A computer session requires a server configured with `Door::with_computers`.
The gate runs on the authenticated host connection and signs a short-lived
`plexus_permissions::computer::Delegation` over the exact host, browser,
owner, group, admission, operations and fresh challenge. A relay-only server
can handle legacy group messages but cannot authorize protected services.
Only the check-service fixture grants diagnostic Echo. App2 does not grant
it. This example runs against the fixture.

After pairing, open a local session on the device. The browser build generates `EchoClient` from the local server's IR. The session checks the server's Plexus hello against that interface hash.

```ts
const session = await device.connect();
try {
  const reply = await session.echo.say("hello");
  console.log(reply.text, reply.caller);
  for await (const {index, text} of session.echo.count(100, "hello")) {
    console.log(index, text);
    if (index === 3) break; // iterator return sends Plexus cancel
  }
} finally {
  await session.close();
}
```

One reader owns this device's durable MLS outbox cursor at a time. A local session consumes both control and RPC entries. The original `send`, `follow` and `history` API remains available for the prototype's offline text exchange. Each valid legacy text reply encountered by the session is saved in history.

### Private computer sessions

A gated door requires `computer.version` 2. The group host signs the same
version in its challenge. Keep browser, relay and Locus builds matched.
Upgrade the executable when idle and keep the existing private directory,
keys and database. A direct owner restarts with `locus resume`. Registered
group computers restart with the original `locus group` command.

With `remember_agents` enabled, Locus uses the same private directory to
resume running Codex and Claude sessions when the host restarts. Only one
host can own that directory. A direct host restores local agents at startup.
A group-only host waits for an authenticated writer. Managed profiles also
require current authorization. Dispatch rechecks the project and model
route before launch. No message is replayed.

Set `"restart_agents": false` alongside `"remember_agents": true` in the
program list for manual resume only. Stopping an agent explicitly clears
its restart marker. Older sessions without a marker stay manual.

Dispatch keeps durable public turns and delivery state in the private
`dispatch-conversations` directory beside `locus.json`. With
`remember_agents` disabled, only explicit conversation assignments and
native continuations retain manual-only owner resume handles there.
Ordinary launches and terminal input do not enable automatic restart.
Adopted private sessions require the original owner's live history and
write authorization before they can resume.

After the outer channel opens, both sides authenticate the other sender
against the paired roster. They establish fresh, independent two-party MLS
groups for input and output before exchanging application frames. Another
member can see routing metadata and encrypted records. The directory sees
the authenticated browser key on renewal. It cannot read the application
frames through that API. Standalone `device.send` / `device.follow` remain
shared-group text and are outside the private computer protocol.

The machine intersects signed authority with its own device restrictions.
`computer.access` reports whether this channel may send input. Plexus checks
each received operation too. A local change to watch-only, permission
withdrawal or failed renewal ends dependent work. Reconnect for a new grant.
The paired host samples remote permissions every 850 ms between requests
with a three-second request timeout. Revocation cannot undo completed effects.

### Frames, receipts and session lifetime

The public service carries its existing opaque bytes. Each channel record is one MLS private application message. Its plaintext starts with the four bytes `ff 50 58 01`, followed by the one-byte operation below. Sizes in the table are bytes. The prefix starts with invalid UTF-8 to keep it distinct from the text API.

| Op | Body | Meaning |
| --- | --- | --- |
| 1 | browser nonce (16), MLS signing key (32), device identity (1–255) | Request a channel. |
| 2 | same nonce (16), fresh machine session ID (16) | Accept this request. |
| 3 | session ID (16), final flag (0 or 1), payload | Carry a fragment of an opening or private MLS record. |
| 4 | session ID (16) | The machine has ended this session. |
| 5 | session ID (16) | The page requests closure. |
| 6 | session ID (16), consumed offset (8, big-endian) | Acknowledge one data entry in the opposite log. |
| 7 | session ID (16), two or more length-prefixed frames | Carry waiting whole frames in order. Each length is a 4-byte big-endian integer. The lengths and frames together fit in 900 KiB. |
| 8 | session ID (16) | The page offers batching and a larger window. The machine echoes this record to accept. |

The machine's end of the channel is `plexus-mls`'s `Machine` (LTRANSPORT-11); the daemon attaches it to the door and serves each session it accepts. Every record's MLS sender, as OpenMLS authenticated it, is checked against its session's member and the group's current roster, and an open request must name the key and identity that sealed it. This repository enrolls one remote member per group. The native server runs with `serve_as` and a principal of `key:` followed by the lowercase hex of the device's MLS signature key (LTRANSPORT-12), the principal pinned TLS writes for the same key. The public service's TLS caller never supplies that principal.

A Plexus frame can be up to 32 MiB. Both ends start with a single unacknowledged fragment. After the session negotiates operation 8, each end allows up to **16 unacknowledged data entries and 4 MiB of channel plaintext** across all its calls. This includes operation headers, fragment flags and batch lengths. Each receipt must match the oldest outstanding entry's committed offset. Receipts continue to travel when the data window is full. Older peers keep their original wire format and window.

After window negotiation the browser collects frames from the current turn and posts them on the next microtask, without a timer. The sender packs as many whole frames as fit in one entry. Larger frames cross as consecutive fragments of up to 900 KiB. Both ends dispatch only whole frames. The page commits each opened MLS state with its outbox cursor before returning credit to the transport. The window leaves room for MLS overhead and receipts under the 16 MiB retention budget. A reader absent past the service's age limit can still see a gap.

Plexus owns method dispatch, ordering, stream credit and cancel. The page starts a stream with one item of credit. It samples the first four consumed items of a general stream to size its window. For `dispatch.watch`, whose PTY output chunks have a known size limit, prefetch starts after the first consumed record. The target is at most 256 items and shrinks for larger observed frames. When the window holds at least 16 items the reader waits until one quarter remains before topping up. For example a 256-item stream can consume 192 items per top-up. Smaller windows still top up at half. Each grant stays within the same cap, with fewer ordered appends on a slow link. A stopped iterator exhausts its remaining credit, and returning it cancels the stream.

Each handshake uses fresh random nonces and session IDs. Only the machine's current in-memory session accepts frame data. The local receive transaction commits the ciphertext, advanced MLS state and inbox offset **before** passing a frame to the server. A redelivered offset or replayed MLS ciphertext cannot dispatch it again. A door reconnect, inbox gap, explicit close or replacement ends the old session. The local database keeps the session ID so the restarted machine can post its end notification, retrying the identical ciphertext if the append answer was lost. A queued old handshake can only obtain a new session ID. Frames from the previous session cannot use it.

If the machine disappears, an append or receipt fails, or the watch ends before the call's end frame, the page reports **local call outcome unknown**. An open may have been committed just before the machine died, and the method may already have run. Open a fresh session for new calls. The module does not automatically retry an invocation. The page checks destination connectivity every two seconds. It allows 15 seconds for the handshake or an inbox fragment receipt. These checks do not append heartbeat entries.

The [channel measurements](check/README.md#channel-throughput-and-latency) include paired terminal output, typing latency, a delayed link and the reader window under load.

## Use the same terminal at the machine and in the browser

Before starting the daemon, put `locus.json` in its destination data directory. Supply absolute paths to the executable and each permitted working directory. For example, an owner who wants to allow Claude in one project could supply the following file, with paths replaced for their machine.

```json
{
  "programs": {"claude": ["/opt/agents/bin/claude"]},
  "folders": ["/home/owner/project"],
  "env": {"HOME": "/home/owner", "TERM": "xterm-256color", "PATH": "/usr/bin:/bin"}
}
```

The private `computer.access` response includes `choices.folders` and
`choices.agents` only for a paired or terminal session authorized for both
`terminal.read` and `terminal.write`. Each agent entry maps a program name
to its structured kind. Arguments and environment stay on the computer.
Desktop, inbox and read-only sessions omit these launch choices.

A missing list allows no starts. The daemon reads the list at startup. Folder matching is exact after resolving symlinks and `..`. A program's array contains its executable and any fixed arguments. The caller selects only the program name and working directory. The child gets the configured environment and a default `SHELL=/bin/sh`.

With the daemon running, the owner can start the listed program from its project directory.

```sh
relay run claude
```

The CLI selects the sole running destination under the default data directory. Use `--destination NAME` to choose one, or pass the daemon's `--data DIR` and any `--key-file FILE` override. The owner connection is mutually authenticated TLS on 127.0.0.1. It works while the destination is disconnected from the public service. `relay join SESSION` opens an existing terminal at its current screen. Adding `--after OFFSET` resumes from a saved output or resize offset.

The paired headless page module can list sessions and follow the one started at the machine.

```ts
const session = await device.connect();
try {
  const terminals = await session.terminals();
  const [chat] = await terminals.sessions();
  const decoder = new TextDecoder();
  for await (const { frame, offset } of terminals.follow(chat.id)) {
    if (frame.tag === "screen") console.log(offset, frame.val.text);
    if (frame.tag === "output") console.log(offset, decoder.decode(frame.val, { stream: true }));
  }
} finally {
  await session.close();
}
```

A page with input permission can call `await terminals.write(chat.id, new TextEncoder().encode("hello\r"))` while following. `follow(id)` gives the current screen, then live changes. `follow(id, 0n)` reads the session from the beginning, and `follow(id, offset)` resumes strictly after that event. Each PTY has one local output log. Ended sessions remain readable for the daemon's lifetime.

Device administration commands at the machine take the same destination flags.

```sh
relay devices
relay watch-only DEVICE
relay allow-input DEVICE
relay remove DEVICE
```

Use the `key:…` identifier printed by `relay devices`; the `mls:…` name an earlier build printed still finds the same device. Pairing grants terminal input by default. Watch-only devices can list sessions and read their output. The daemon checks permission for each mutation and each chunk of streamed input. Removal commits an MLS epoch change, posts it before anything sealed after it, ends the device's sessions, and rejects earlier-epoch input. The terminal and its log stay available to the owner. The supplied pairing build enrolls one browser. Enrolling another device with the retained owner's credential belongs to RELAY-6.

## Axon walkthrough

Run these commands in `plexus-relay/` with the supplied Plexus checkouts beside it. Build the matching sibling version of Axon for its keyed-child syntax.

```sh
cargo build --locked --workspace --target-dir target
cargo build --locked --manifest-path ../plexus-locus/Cargo.toml --target-dir target --bin locus
cargo build --locked --manifest-path ../axon/Cargo.toml \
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

If retention has advanced past the local cursor, the service persists the last missing range in `destinations` and `find` as `last-gap`. Offsets `after + 1` through `first - 1` have been lost. The local relay advances its cursor to `first - 1`, prints the loss to stderr, records the range, and resumes at `first`. Its gap history is available with `SELECT missing_from, first FROM gaps ORDER BY missing_from` in `mls.db`.

On the laptop, `--data DIR` holds `DIR/mls.db`, held by one process at a time (`DIR/lock`): `plexus-mls`'s group, inbox cursor and posting queue, and the daemon's own tables (identity, pairing, devices, gaps). It is bound to the relay and local keys, person and destination, and to the admission it first served. For the prototype's text API, each received entry, its offset, and its sealed reply are committed together. A reply, a Welcome or a removal's commit waits in one queue and is posted in order, before any channel record sealed after it. If it loses the reply, repeating the post gets the original outbox offset. A forgotten and reaccepted destination is refused: its logs start again at one, which the group's cursor cannot follow, so it is paired again in a new directory. `relay pair` makes the group when the directory has none; while the daemon runs, a reissued invitation is written beside the group it holds.

A directory an earlier build kept as `DIR/local.db` is imported once, at the first `relay` or `relay pair`: the group and its cursor (`State::import`), the invitation and owner's credential, each enrolled device under its key (its pinned key, or for a pairing older than the pin the group's one other leaf) with its watch-only setting, and whatever was not yet posted (a text reply, a removal's commit, a live session's end). Nobody pairs again. Then `local.db` is marked moved and its copy of the group's keys erased, so that neither a deleted `mls.db` nor the earlier build can bring back a ratchet that has moved on.

## Storage and cursors

The standalone service requires `--data DIR` or `PLEXUS_DATA` and keeps `DIR/relay.db` across process restarts. It opens SQLite through `plexus::Store` with WAL and full synchronous commits. The authenticated TLS principal identifies the person. Only that person's destinations appear in discovery or open as children. `accept` takes the public TLS principal the destination must prove on the door.

Each inbox and outbox assigns dense offsets beginning at one and commits an append before returning the offset. Bytes on the wire use padded standard base64. The message limit is **1 MiB**. Each log retains the latest **16 MiB** of payloads for up to **7 days**. The store checks age on reads and appends, and the service sweeps idle logs every minute. It retains SHA-256 digest and offset receipts until the destination is forgotten, so an identical resend returns its original offset even after the payload expires. These receipts can continue to grow. Forgetting a destination deletes its admission, both logs and their receipts.

`read` and `watch` take the last offset already seen. Use `0` to begin. A read page contains `items` and, when more entries remain, a `next` offset to pass as `after`. An entry has `offset`, `at` (Unix seconds) and `sealed`. A reader opening behind retention receives the `gap` error with the first available offset. Resume with `after = first - 1`. When all entries have expired, `first` is the next offset to be assigned. An open watch overtaken by retention continues at the first surviving offset. The jump between delivered offsets identifies the gap.

`destinations` and `find` page in destination-name order. Pass the returned `next` string unchanged as the next `--after`. Each search key is optional and matches exactly. Page sizes are bounded to 1–100 items. An outbox read page also caps its payloads at 8 MiB. When the byte limit shortens a page, continue from its returned offset.

### Short-lived TURN credentials

For forced relay, put the following in the host data directory as `desktop-ice.json`. Replace the example URL with the operator's TURN service.

```json
{"turnRest":true,"iceTransportPolicy":"relay","iceServers":[{"urls":["turns:turn.example.org:5349?transport=tcp"],"username":"","credential":""}]}
```

Set up the [coturn REST authentication mechanism](https://github.com/coturn/coturn/blob/master/README.turnserver) with a dedicated random shared secret. Store that same secret (at least 32 characters) in `turn.secret` beside the JSON, readable only by the host account (0600). Trust each issuing host as a credential issuer. Keep clocks synchronized and rotate the secret if an issuer is compromised.

The generated turn client requests a new credential through the paired channel before opening a desktop. Each end gets a separate five-minute username. Expiration bounds new allocations. The desktop grant and the authenticated channel still control active sessions. Static host passwords stay private. Migrate a static relay-only configuration to REST before using this browser. Without ICE configuration both sides retain the existing direct path.

### One item at a time

The local computer owner can give the current desktop grantee one clipboard item or file. View, control and standing access each start with both transfer slots empty. Check the exact public key with `menger-pair devices`, then supply the selected bytes on standard input.

```sh
menger-pair share KEY clipboard < selected-text.txt
menger-pair share KEY file < selected-document
```

For a separate connection insert `--connection ID` after `share`. With the standalone CLI use `relay share KEY --mode file` and the same owner flags as the desktop command. In the browser open Desktop and choose Copy shared text or Download shared file. Files download as shared-item.bin. Each item is limited to 64 KiB and expires after two minutes. A new item replaces the previous one of the same kind. Removing or changing a grant clears pending items. The browser needs clipboard permission to copy text. The service consumes an item on receipt even if a local save fails.

This is host-to-browser only. No remote path selection, automatic clipboard synchronization, or client-to-host upload is enabled.

### Optional attested browser enrollment

On an App2 Linux computer install a private policy at `~/.local/share/menger-app2/attestation.json` before pairing. For standalone hosts set `LAYERS_ATTESTATION_POLICY` to the same absolute file path in the daemon and enrollment commands. Use a new computer group for an all-attested roster. For an existing group review the current keys and retire any that lack the required assurance. This setting protects future registrations. It does not reverify existing members.

The policy is a nonempty JSON array. Each row contains the independently verified authenticator model UUID in `aaguid` and a path in `ca_pem` to its trusted attestation root certificate, relative to the policy file. Maintain these roots and check vendor revocations separately. Restart the host with this policy before issuing codes. Each new browser must approve sharing its authenticator model and pass local user verification. Unlisted, syncable and unattested credentials are refused.

Once required, losing the policy prevents the host from reopening the group. Back up the policy and certificates. Restore them to regain access. The attested credential authorizes enrollment. The browser still stores the separate MLS signing key under its device wrapping keys.

### Group access and the text inbox

Use the same host seed that signed the Axon registration. The origin is the
trusted group policy service. It authenticates users and supplies the group
ceiling and individual grants. Only use HTTP for loopback testing.

```sh
locus group --origin "$ORIGIN" --group "$GROUP" --key-file host.key --server-key "$PIN" --data . --mode chat
```

Use mode connect for a computer that may be reached but cannot chat.
Run under a supervisor for reconnection. Each new connection needs fresh
openings. Stopping this process immediately withdraws the local grant.
Each session expires in five minutes. A policy edit retires the sessions
whose grants changed, even after a fast regrant. Unrelated sessions survive.
A supplied `--server-key` is required for service modes. Use
`--mode terminal.read,terminal.write` and configure `locus.json` to let
authorized browsers start agents. For desktop choose `desktop.view` and add
`desktop.control` only if required. Each service also needs matching grants.
The `chat` mode alone exposes a local text endpoint. Its JSON lines on stdout carry
id, user and text. Reply on stdin with the same id and a text field (up to
4096 UTF-8 bytes). Treat those lines as untrusted text. Never pipe them to a
shell or an agent with ambient permissions.

After building browser/build.sh and the locus binary, run
`cd browser && LOCUS=../target/debug/locus node --test private.test.mjs`.
The browser module and the native host must agree on the signed opening
and on both independently keyed MLS channels.
