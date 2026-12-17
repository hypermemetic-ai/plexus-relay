# plexus-desktop

A locus mounts the desktop service on each paired Plexus connection. One shared policy per computer controls one interactive viewer and independently authorized observers. The same mount serves `desktop`, `turn` and `transfer`.

```text
local owner ── grant / revoke ──▶ Policy
                                    │
paired session ── device key ──▶ desktop.access
                               desktop.open ── WebRTC ── private screen provider
                               desktop.revoke
```

## Mounting the service

```rust
use plexus_desktop::{Policy, mount};
use std::path::Path;
use tokio::sync::watch;

fn attach(
    policy: &Policy,
    server: &mut plexus::Server,
    principal: String,
    disconnected: watch::Receiver<()>,
    permission: impl Fn() -> Option<bool> + Send + Sync + 'static,
) {
    let context = policy.session(principal, disconnected, permission);
    mount(server, Some(context));
}

let policy = Policy::new(Path::new("/run/example"));
```

Derive the principal from the authenticated connection. Keep the watch sender until the connection closes. The permission callback returns `None` for lost membership, `Some(false)` for watch-only and `Some(true)` for input eligibility. Keep the callback independent of the desktop policy lock.

Only the local owner issues grants through `Policy::access`. View and control expire after 15 minutes. Admin allows new 15-minute sessions until revoked or the process exits. Call `Policy::revoke(key, true)` on downgrade and `Policy::revoke(key, false)` on removal to stop affected streams immediately. Replacing the grant also discards pending transfers.

## Screen observations

A paired principal can request images or just change notifications. On the computer, use the full device key from `locus devices`. Each of the three optional grants below lasts 15 minutes. Choose only the ones needed. None grants input, a WebRTC session, clipboard or file access.

```sh
locus desktop "$DEVICE" --mode observe
locus desktop "$DEVICE" --mode changes
locus desktop "$DEVICE" --mode recall
locus desktop "$DEVICE" --mode observations
```

The last command lists the active observation grants for that key. Use `no-observe`, `no-changes` or `no-recall` to withdraw one. The `off` mode removes all desktop grants for that key. Reissuing a grant ends subscriptions using the old one. Removing a device also ends its subscriptions. The existing `desktop.access` result describes the interactive session grant only.

| Plexus method | Grant | Result |
| --- | --- | --- |
| `desktop.snapshot` | observe | Wait up to 45 seconds for a fresh frame |
| `desktop.observe` | observe | First frame followed by changed frames |
| `desktop.changes` | changes | Revision and source dimensions only |
| `desktop.recall` | recall | Most recent retained frame at least `ago-ms` milliseconds old, or absent |

A successful poll with no change in 30 seconds and a history lookup with
no retained frame both return None. In the native JSON protocol this is
`"none"`. Read a present frame or change under `some`. A revoked grant
returns `denied`. A failed capture returns `unavailable`. Each ends an
active observation with the error. Clients can retry after resolving the
problem.

Axon discovers these methods from the paired service. With an MLS-enabled Axon and an already enrolled device, run a single observation as follows. Supply your device key file, relay public principal and MLS address through the shell variables.

```sh
axon -j --key-file "$DEVICE_KEY" --server-key "$RELAY_PIN" "$MLS_ADDRESS" desktop snapshot
```

Frames contain JPEG data in `jpeg-base64`, encoded width and height, original source dimensions, a revision and age in milliseconds. Sampling is capped at two frames per second. Each image fits within 1440 × 900 and 384 KiB before base64. Changes are detected on the encoded image and dimensions. Slow consumers may skip intermediate updates. A revision identifies visual changes within a host process.

The first request uses the selected built-in capture provider and may prompt for OS consent. Simultaneous subscribers share capture. During an interactive native WebRTC session they receive samples from that session. Switching capture modes can require fresh portal approval. External commands and RFB socket providers return unavailable. Locus never substitutes a different local screen for them.

History is disabled by default. While capture is requested and at least one explicit recall grant exists, the host keeps up to 30 seconds or 8 MiB of sampled JPEG payloads in memory, whichever limit comes first. Granting recall alone does not start capture. A reader cannot retrieve frames from before its own grant. History is cleared when the last sampler stops or the last recall grant is removed. A recall grant can see samples taken for other subscribers. Clients can retain frames they already received.

### Axon automation and App2 supervision

The computer owner can expose just the desktop activation to an agent.
Run `axon enroll studio` on the agent side, verify its public principal,
then run the following on the computer with a running Locus owner service.
Select only the needed grants from the example.

```sh
locus axon "$AGENT_KEY" --mode observe,changes,recall,input,inspect
```

The foreground command prints a loopback WSS endpoint and temporary TLS
principal. Pass both to `axon enroll studio URL SERVER_PIN` over a trusted
channel. Use a protected port forward for a remote agent. Only the approved
agent key can authenticate. The lease closes after 15 minutes or when the
owner stops the command. The scoped listener has no terminal or owner mount.
Treat input as authority to operate applications with the desktop user's
privileges, including opening a terminal. A separate OS account or VM is
appropriate for untrusted agents.

| Grant | Methods and limits |
| --- | --- |
| observe | snapshot, observe and region in source pixels up to 400,000 pixels |
| changes | changes and wait-for-change with a revision and a 30-second timeout |
| recall | Read recent frames since approval while sampling or viewing native video |
| input | pointer, click, keyboard, type, scroll and hotkey. Printable ASCII, tab and newline for text |
| inspect | windows and inspect return bounded AT-SPI elements. Focus and activate also require input |
| supervise | Paired browser can see the current controller, pause, resume or revoke. Takeover also requires interactive control |

Each right is optional. `desktop.permissions` reports the caller's current
rights. For an enrolled browser, grant each independently with
`locus desktop "$DEVICE" --mode supervise`, `--mode recall` and either
`--mode view` or `--mode control` as needed. Use `no-<right>` to remove one
optional right. Watch-only members cannot receive input.

Open Desktop in App2 and choose View only to monitor without interrupting.
Pause stops further input while keeping observation available. Revoke agent
withdraws that controller's automation and observation rights. Take over also
connects the authorized browser as controller. A live human controller blocks
new automation input. Independently granted observers can still see the screen.
Recent frames temporarily replaces the live picture. Close it to return.

On Linux, automation requires a native X11 display with XTest. Launch one
Locus process and the target applications inside each `plexus-desktop/virtual-display PROGRAM [ARGS...]`
session. Each gets its own authenticated display and private accessibility
bus. Use a unique Locus data directory per session. This isolates graphics
and accessibility only. Processes still share their Unix user's files.
The launcher expects Xtigervnc, dbus-run-session, and AT-SPI helpers under
`/usr/libexec`. Semantic calls use system Python 3 with PyGObject, Atspi 2
and python-xlib. Select a window by passing its ID to `desktop focus --id ID`.
Title and PID must identify a unique visible window. Reinspect after UI changes.
Password nodes are skipped. Screenshots and other labels can contain secrets.

After building the relay test fixtures, generated browser client and Axon,
run the supervised editor test with GTK 3, Chromium and Pillow installed.

```sh
AXON_BIN=/path/to/axon/target/debug/axon MENGER_LAYERS_ROOT=/path/to/menger-layers \
  CHAT_TEST_XVNC=/path/to/Xtigervnc plexus-desktop/check-observations --agent
```

### Checking the contract

From the relay workspace, build the workspace, check service and generated browser client as in `check/run.sh`. Then run the following commands. The first two inspect the paired schema without granting access. The last runs the Rust clients and a paired browser against a disposable X display. It requires Chromium and Xtigervnc.

```sh
cargo build --locked --manifest-path locus/Cargo.toml --target-dir target -p plexus-locus --example echo-ir
axon --run "$PWD/target/debug/examples/echo-ir --stdio" desktop
CHAT_TEST_XVNC=/path/to/Xtigervnc plexus-desktop/check-observations --browser
```

## Screen providers

Build with exactly one Cargo feature matching the target. Linux is the default. For other platforms use `--no-default-features --features macos` or `--no-default-features --features windows`.

| Target | Source | Control |
| --- | --- | --- |
| Linux X11 | X11 root window | XTest |
| Linux Wayland | Portal-selected stream via PipeWire and system GStreamer | RemoteDesktop portal |
| macOS | Primary display with Screen Recording permission | Accessibility permission |
| Windows | Primary display in the interactive session | Interactive session input |

Native capture encodes VP8 in the Locus process. Linux operators can still configure an external provider with `RELAY_DESKTOP_PROVIDER` or a private `desktop.sock` under the policy directory. These take precedence. Failure or refusal ends the request without switching screens.

Run `cargo test --locked --manifest-path locus/Cargo.toml -p plexus-desktop` from the workspace. The paired Chromium suite in `check/desktop.test.mjs` uses a simulated screen. See `menger-layers/installer/native.md` for single-platform release builds.
