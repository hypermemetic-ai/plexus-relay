//! One live peer per daemon. Only the authenticated MLS session can signal it.
//! The node owns provider selection and the grant. Plexus owns the media session.
mod video;
use crate::Group;
use futures::StreamExt;
use plexus::Transport;
use plexus_transport_webrtc::{
    RTCConfiguration, RTCIceServer, RTCIceTransportPolicy, raw_listener,
};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::{mpsc, watch},
    time::sleep_until,
};
use video::Source;

// Only the local operator chooses the host's ICE servers. Read at connection
// time to allow credential rotation without keeping secrets in MLS history.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Ice {
    #[serde(default)]
    turn_rest: bool,
    ice_servers: Vec<RTCIceServer>,
    ice_transport_policy: RTCIceTransportPolicy,
}

fn settings(path: &std::path::Path) -> anyhow::Result<(RTCConfiguration, bool)> {
    let raw = match std::fs::read(path) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
        Err(e) => return Err(e.into()),
    };
    let mut ice: Ice = serde_json::from_slice(&raw)?;
    anyhow::ensure!(matches!(
        ice.ice_transport_policy,
        RTCIceTransportPolicy::All | RTCIceTransportPolicy::Relay
    ));
    if ice.ice_transport_policy == RTCIceTransportPolicy::Relay {
        anyhow::ensure!(
            ice.ice_servers
                .iter()
                .flat_map(|s| &s.urls)
                .any(|url| url.starts_with("turn:") || url.starts_with("turns:"))
        );
    }
    if ice.turn_rest {
        use std::os::unix::fs::PermissionsExt;
        let file = std::fs::File::open(path.with_file_name("turn.secret"))?;
        anyhow::ensure!(file.metadata()?.permissions().mode() & 0o077 == 0);
        let secret = std::io::read_to_string(file)?;
        let secret = secret.trim_end();
        anyhow::ensure!(secret.len() >= 32);
        let mut issued = false;
        for server in &mut ice.ice_servers {
            anyhow::ensure!(server.username.is_empty() && server.credential.is_empty());
            if server
                .urls
                .iter()
                .any(|u| u.starts_with("turn:") || u.starts_with("turns:"))
            {
                anyhow::ensure!(
                    server
                        .urls
                        .iter()
                        .all(|u| u.starts_with("turn:") || u.starts_with("turns:"))
                );
                let expires = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs()
                    + 300;
                let nonce = getrandom::u64().map_err(|_| anyhow::anyhow!("rng"))?;
                server.username = format!("{expires}:{nonce:016x}");
                server.credential = password(secret.as_bytes(), &server.username);
                issued = true;
            }
        }
        anyhow::ensure!(issued);
    }
    Ok((
        RTCConfiguration {
            ice_servers: ice.ice_servers,
            ice_transport_policy: ice.ice_transport_policy,
            ..Default::default()
        },
        ice.turn_rest,
    ))
}

// coturn REST uses the base64 HMAC-SHA1 of the full expiring username.
fn password(secret: &[u8], name: &str) -> String {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(secret).expect("HMAC key");
    mac.update(name.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

pub(crate) fn configuration(path: &std::path::Path) -> anyhow::Result<RTCConfiguration> {
    Ok(settings(path)?.0)
}

#[plexus::activation]
pub mod turn {
    use super::*;
    pub struct IceRoute {
        pub urls: Vec<String>,
        pub username: String,
        pub credential: String,
    }
    pub struct Routes {
        pub relay_only: bool,
        pub servers: Vec<IceRoute>,
    }
    pub enum TurnError {
        Denied,
        Unavailable,
    }
    pub struct Turn {
        context: Option<Context>,
    }
    impl Turn {
        pub(crate) fn new(context: Option<Context>) -> Self {
            Self { context }
        }

        /// Browser-only credentials for a fresh peer. Never export static secrets.
        pub fn issue(&self) -> Result<Routes, TurnError> {
            let ctx = self.context.as_ref().ok_or(TurnError::Denied)?;
            let grant = ctx.group.desktop.grant.borrow();
            let writable = crate::device_access::writable(&ctx.group, &ctx.principal)
                .ok_or(TurnError::Denied)?;
            let allowed = || {
                grant
                    .as_ref()
                    .is_some_and(|g| g.permits(&ctx.principal, false) && (writable || !g.control))
                    && matches!(ctx.closed.has_changed(), Ok(false))
            };
            if !allowed() {
                return Err(TurnError::Denied);
            }
            let (config, rest) =
                settings(&ctx.group.desktop.socket.with_file_name("desktop-ice.json"))
                    .map_err(|_| TurnError::Unavailable)?;
            if !allowed() {
                return Err(TurnError::Denied);
            }
            let relay_only = config.ice_transport_policy == RTCIceTransportPolicy::Relay;
            if !rest && relay_only {
                return Err(TurnError::Unavailable);
            }
            let servers = if rest {
                config
                    .ice_servers
                    .into_iter()
                    .map(|s| IceRoute {
                        urls: s.urls,
                        username: s.username,
                        credential: s.credential,
                    })
                    .collect()
            } else {
                vec![]
            };
            Ok(Routes {
                relay_only,
                servers,
            })
        }
    }
}

// Each slot holds one item selected by the local owner. The RFB parser
// continues rejecting all clipboard and file extension frames.
#[derive(Default)]
pub(crate) struct Shares(Arc<std::sync::Mutex<[Option<(tokio::time::Instant, String)>; 2]>>);

impl Shares {
    pub(crate) fn give(&self, kind: &str, data: String) -> bool {
        use base64::{Engine, engine::general_purpose::STANDARD};
        if data.len() > 90000 {
            return false;
        }
        let Ok(raw) = STANDARD.decode(&data) else {
            return false;
        };
        if raw.is_empty() || raw.len() > 65536 {
            return false;
        }
        let index = match kind {
            "clipboard" if std::str::from_utf8(&raw).is_ok() => 0,
            "file" => 1,
            _ => return false,
        };
        let Ok(mut items) = self.0.lock() else {
            return false;
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
        items[index] = Some((deadline, data));
        let slots = Arc::downgrade(&self.0);
        tokio::spawn(async move {
            sleep_until(deadline).await;
            if let Some(slots) = slots.upgrade()
                && let Ok(mut current) = slots.lock()
                && current[index]
                    .as_ref()
                    .is_some_and(|(expiry, _)| *expiry <= deadline)
            {
                current[index] = None;
            }
        });
        true
    }
    fn read(&self, kind: &str, take: bool) -> Option<String> {
        let index = match kind {
            "clipboard" => 0,
            "file" => 1,
            _ => return None,
        };
        let mut items = self.0.lock().ok()?;
        let entry = &mut items[index];
        if entry.as_ref()?.0 <= tokio::time::Instant::now() {
            *entry = None;
            return None;
        }
        if take {
            Some(entry.take()?.1)
        } else {
            Some(String::new())
        }
    }
}

#[plexus::activation]
pub mod transfer {
    use super::*;
    pub struct Transfer {
        context: Option<Context>,
    }
    impl Transfer {
        pub(crate) fn new(context: Option<Context>) -> Self {
            Self { context }
        }
        pub fn available(&self) -> Vec<String> {
            ["clipboard", "file"]
                .into_iter()
                .filter(|kind| self.read(kind, false).is_some())
                .map(String::from)
                .collect()
        }
        pub fn receive(&self, kind: String) -> Option<String> {
            self.read(&kind, true)
        }
    }
    impl Transfer {
        fn read(&self, kind: &str, take: bool) -> Option<String> {
            let ctx = self.context.as_ref()?;
            let held = ctx.group.desktop.grant.borrow();
            let grant = held.as_ref()?;
            let writable = crate::device_access::writable(&ctx.group, &ctx.principal)?;
            if (grant.control && !writable)
                || !grant.permits(&ctx.principal, false)
                || !matches!(ctx.closed.has_changed(), Ok(false))
            {
                return None;
            }
            grant.shares.read(kind, take)
        }
    }
}

pub(crate) struct Grant {
    pub shares: Shares,
    pub principal: String,
    pub control: bool,
    // Only a local owner can issue a standing desktop management grant.
    // Even for that grant, each connection has its own 15-minute limit.
    pub until: Option<tokio::time::Instant>,
}

pub(crate) struct Policy {
    pub(crate) socket: std::path::PathBuf,
    slot: Arc<tokio::sync::Semaphore>,
    pub grant: watch::Sender<Option<Grant>>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            socket: Default::default(),
            slot: Arc::new(tokio::sync::Semaphore::new(1)),
            grant: watch::channel(None).0,
        }
    }
}

impl Policy {
    pub fn new(dir: &std::path::Path) -> Self {
        Self {
            socket: dir.join("desktop.sock"),
            ..Self::default()
        }
    }
}

impl Grant {
    pub fn mode(&self) -> &'static str {
        if self.until.is_none() {
            "admin"
        } else if self.control {
            "control"
        } else {
            "view"
        }
    }

    pub fn permits(&self, principal: &str, control: bool) -> bool {
        self.principal == principal
            && (!control || self.control)
            && self
                .until
                .is_none_or(|expiry| tokio::time::Instant::now() < expiry)
    }
}

#[derive(Clone)]
pub(crate) struct Context {
    pub group: Arc<Group>,
    pub principal: String,
    pub closed: watch::Receiver<()>,
}

#[plexus::activation]
pub mod desktop {
    use super::*;
    use futures::{Stream, stream};

    pub struct PermissionReport {
        pub device: String,
        pub permission: String,
    }

    pub struct Answer {
        pub request: String,
        pub mode: String,
        pub sdp: String,
    }

    pub enum DesktopError {
        Denied,
        InvalidOffer,
        Busy,
        Unavailable,
    }

    pub struct Desktop {
        context: Option<Context>,
    }

    impl Desktop {
        pub(crate) fn new(context: Option<Context>) -> Self {
            Self { context }
        }

        /// The node identifies the caller from the sealed channel alone.
        pub fn access(&self) -> Result<PermissionReport, DesktopError> {
            let ctx = self.context.as_ref().ok_or(DesktopError::Denied)?;
            let grants = ctx.group.desktop.grant.borrow();
            let writable = crate::device_access::writable(&ctx.group, &ctx.principal)
                .ok_or(DesktopError::Denied)?;
            let permission = grants
                .as_ref()
                .filter(|g| g.permits(&ctx.principal, false) && (writable || !g.control))
                .map_or("off", Grant::mode);
            Ok(PermissionReport {
                device: ctx.principal.clone(),
                permission: permission.into(),
            })
        }

        /// Surrender only the calling device's own access.
        pub fn revoke(&self) -> Result<(), DesktopError> {
            let ctx = self.context.as_ref().ok_or(DesktopError::Denied)?;
            ctx.group.desktop.grant.send_if_modified(|current| {
                if current
                    .as_ref()
                    .is_some_and(|g| g.principal == ctx.principal)
                {
                    *current = None;
                    true
                } else {
                    false
                }
            });
            Ok(())
        }

        /// The answer is the first item. Cancelling the stream closes the peer.
        pub fn open(
            &self,
            request: String,
            mode: String,
            sdp: String,
        ) -> Result<impl Stream<Item = Answer>, DesktopError> {
            let ctx = self.context.as_ref().ok_or(DesktopError::Denied)?;
            let control = match mode.as_str() {
                "view" => false,
                "control" => true,
                _ => return Err(DesktopError::Denied),
            };
            let writable = crate::device_access::writable(&ctx.group, &ctx.principal)
                .ok_or(DesktopError::Denied)?;
            if control && !writable {
                return Err(DesktopError::Denied);
            }
            let mut grant = ctx.group.desktop.grant.subscribe();
            let until = grant
                .borrow_and_update()
                .as_ref()
                .filter(|g| g.permits(&ctx.principal, control))
                .map(|g| {
                    g.until
                        .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(900))
                })
                .ok_or(DesktopError::Denied)?;
            let slot = ctx
                .group
                .desktop
                .slot
                .clone()
                .try_acquire_owned()
                .map_err(|_| DesktopError::Busy)?;
            if request.len() != 36 || uuid::Uuid::parse_str(&request).is_err() {
                return Err(DesktopError::InvalidOffer);
            }
            let path = ctx.group.desktop.socket.clone();
            let source = Source::resolve(&path, std::env::var_os("RELAY_DESKTOP_PROVIDER"))
                .map_err(|_| DesktopError::Unavailable)?;
            let config = configuration(&path.with_file_name("desktop-ice.json"))
                .map_err(|_| DesktopError::Unavailable)?;
            let native = sdp.lines().any(|line| line.starts_with("m=video "));
            let label = if native { "desktop-input/1" } else { "rfb" };
            let (listener, offers) =
                raw_listener(&ctx.principal, config, label).map_err(|_| DesktopError::Denied)?;
            let (answers, video) = if native {
                let (answers, video) = offers
                    .submit_video(&ctx.principal, sdp)
                    .map_err(|_| DesktopError::InvalidOffer)?;
                (answers.boxed(), Some(video))
            } else {
                (
                    offers
                        .submit(&ctx.principal, sdp)
                        .map_err(|_| DesktopError::InvalidOffer)?
                        .boxed(),
                    None,
                )
            };
            let mut closed = ctx.closed.clone();
            let (tx, rx) = mpsc::channel(1);
            tokio::spawn(async move {
                let _slot = slot;
                let signal = async {
                    futures::pin_mut!(answers);
                    if let Some(sdp) = answers.next().await
                        && tx.send(Answer { request, mode, sdp }).await.is_ok()
                    {
                        let _ = answers.next().await;
                    }
                };
                let service = async {
                    if let Ok(link) = listener.link().await {
                        let _ = source.serve(link.channel, control, video).await;
                    }
                };
                tokio::select! {
                    biased;
                    _ = closed.changed() => {},
                    _ = grant.changed() => {},
                    _ = sleep_until(until) => {},
                    _ = tx.closed() => {},
                    _ = signal => {},
                    _ = service => {},
                }
            });
            Ok(stream::unfold(rx, |mut rx| async move {
                rx.recv().await.map(|answer| (answer, rx))
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn transfer_is_single_use_and_independent() {
        let shares = Shares::default();
        assert!(!shares.give("clipboard", "/w==".into()));
        assert!(shares.give("file", "/w==".into()));
        assert!(shares.read("clipboard", true).is_none());
        assert!(shares.give("clipboard", "YWJj".into()));
        assert_eq!(shares.read("file", true).as_deref(), Some("/w=="));
        assert!(shares.read("file", true).is_none());
        shares.0.lock().unwrap()[0].as_mut().unwrap().0 = tokio::time::Instant::now();
        assert!(shares.read("clipboard", true).is_none());
    }

    #[test]
    fn invalid_ice_settings_do_not_enable_direct_connections() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("desktop-ice.json");
        for config in [
            r#"{"iceTransportPolicy":"relay","iceServers":[]}"#,
            "{}",
            "invalid",
        ] {
            std::fs::write(&path, config).unwrap();
            assert!(configuration(&path).is_err());
        }
    }
}
