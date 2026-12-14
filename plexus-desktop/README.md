# plexus-desktop

A locus mounts the desktop service on each paired Plexus connection. One shared policy per computer controls one active viewer. The same mount serves `desktop`, `turn` and `transfer`.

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

## Screen providers

Build with exactly one Cargo feature matching the target. Linux is the default. For other platforms use `--no-default-features --features macos` or `--no-default-features --features windows`.

| Target | Source | Control |
| --- | --- | --- |
| Linux X11 | X11 root window | XTest |
| Linux Wayland | Portal-selected stream via PipeWire and system GStreamer | RemoteDesktop portal |
| macOS | Primary display with Screen Recording permission | Accessibility permission |
| Windows | Primary display in the interactive session | Interactive session input |

Native capture encodes VP8 in the Locus process. Linux operators can still configure an external provider with `RELAY_DESKTOP_PROVIDER` or a private `desktop.sock` under the policy directory. These take precedence. Failure or refusal ends the request without switching screens.

Run `cargo test --locked -p plexus-desktop` from the workspace. The paired Chromium suite in `check/desktop.test.mjs` uses a simulated screen. See `menger-layers/installer/native.md` for single-platform release builds.
