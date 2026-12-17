#![doc = include_str!("../README.md")]
#[cfg(any(
    not(any(feature = "linux", feature = "macos", feature = "windows")),
    all(feature = "linux", any(feature = "macos", feature = "windows")),
    all(feature = "macos", feature = "windows")
))]
compile_error!("Select exactly one desktop provider: linux (default), macos or windows");

#[cfg(any(
    all(feature = "macos", not(target_os = "macos")),
    all(feature = "windows", not(windows)),
    all(feature = "linux", not(target_os = "linux"))
))]
compile_error!("Provider must match the target OS");
mod actions;
#[cfg(all(feature = "linux", target_os = "linux"))]
#[path = "video.rs"]
mod external;
mod observations;
#[cfg(any(
    all(feature = "windows", windows),
    all(feature = "macos", target_os = "macos")
))]
mod platform;
mod semantic;
#[path = "physical.rs"]
mod video;
#[cfg(all(feature = "linux", target_os = "linux"))]
mod wayland;
#[cfg(all(feature = "linux", target_os = "linux"))]
mod x11;

/// The provider selected for this locus build.
pub const PROVIDER: &str = if cfg!(feature = "linux") {
    "linux"
} else if cfg!(feature = "macos") {
    "macos"
} else {
    "windows"
};
use futures::StreamExt;
use plexus::PeerInterface;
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
    let ice: Ice = serde_json::from_slice(&raw)?;
    #[cfg(unix)]
    let mut ice = ice;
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
        #[cfg(windows)]
        anyhow::bail!("TURN signing secrets require Unix owner-only storage");
        #[cfg(unix)]
        {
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
#[cfg(unix)]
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
            let grant = ctx.policy.grant.borrow();
            let writable = (ctx.writable)().ok_or(TurnError::Denied)?;
            let allowed = || {
                grant
                    .as_ref()
                    .is_some_and(|g| g.permits(&ctx.principal, false) && (writable || !g.control))
                    && matches!(ctx.closed.has_changed(), Ok(false))
            };
            if !allowed() {
                return Err(TurnError::Denied);
            }
            let (config, rest) = settings(&ctx.policy.socket.with_file_name("desktop-ice.json"))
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
    fn read(&self, kind: &str, take: bool) -> Result<Option<String>, transfer::TransferError> {
        use transfer::TransferError::Unavailable;
        let index = match kind {
            "clipboard" => 0,
            "file" => 1,
            _ => return Err(Unavailable),
        };
        let mut items = self.0.lock().map_err(|_| Unavailable)?;
        let entry = &mut items[index];
        if entry
            .as_ref()
            .is_none_or(|e| e.0 <= tokio::time::Instant::now())
        {
            *entry = None;
            return Ok(None);
        }
        if take {
            Ok(entry.take().map(|e| e.1))
        } else {
            Ok(Some(String::new()))
        }
    }
}

#[plexus::activation]
pub mod transfer {
    use super::*;
    pub enum TransferError {
        /// The requested transfer is unavailable or unauthorized.
        Unavailable,
    }
    pub struct Transfer {
        context: Option<Context>,
    }
    impl Transfer {
        pub(crate) fn new(context: Option<Context>) -> Self {
            Self { context }
        }
        pub fn available(&self) -> Result<Vec<String>, TransferError> {
            let mut items = Vec::new();
            for kind in ["clipboard", "file"] {
                if self.read(kind, false)?.is_some() {
                    items.push(String::from(kind));
                }
            }
            Ok(items)
        }
        pub fn receive(&self, kind: String) -> Result<String, TransferError> {
            self.read(&kind, true)?.ok_or(TransferError::Unavailable)
        }
    }
    impl Transfer {
        fn read(&self, kind: &str, take: bool) -> Result<Option<String>, TransferError> {
            use TransferError::Unavailable;
            let ctx = self.context.as_ref().ok_or(Unavailable)?;
            let held = ctx.policy.grant.borrow();
            let grant = held.as_ref().ok_or(Unavailable)?;
            let writable = (ctx.writable)().ok_or(Unavailable)?;
            if (grant.control && !writable)
                || !grant.permits(&ctx.principal, false)
                || !matches!(ctx.closed.has_changed(), Ok(false))
            {
                return Err(Unavailable);
            }
            grant.shares.read(kind, take)
        }
    }
}

struct Grant {
    pub shares: Shares,
    pub principal: String,
    pub control: bool,
    // Only a local owner can issue a standing desktop management grant.
    // Even for that grant, each connection has its own 15-minute limit.
    pub until: Option<tokio::time::Instant>,
}

#[derive(Clone)]
pub struct Policy {
    observations: observations::ObservationService,
    input: Arc<tokio::sync::Mutex<()>>,
    inspection: Arc<tokio::sync::Mutex<()>>,
    pub(crate) socket: std::path::PathBuf,
    slot: Arc<tokio::sync::Semaphore>,
    grant: watch::Sender<Option<Grant>>,
    // A local override of a standing browser policy must survive a restart.
    on_withdraw: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    delegated: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            observations: Default::default(),
            input: Default::default(),
            inspection: Default::default(),
            socket: Default::default(),
            slot: Arc::new(tokio::sync::Semaphore::new(1)),
            grant: watch::channel(None).0,
            on_withdraw: None,
            delegated: false,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum AccessError {
    UnknownDevice,
    InvalidMode,
    WatchOnly,
    Storage,
}

impl Policy {
    /// Give an authenticated browser its own permission channel. The capture
    /// slot, input lock and supervision observations are still shared by the host. An
    /// unrelated browser opening chat cannot replace an active viewer.
    /// Callers enforce the signed permit on every service call and close the
    /// context when its lease ends. Each open still expires after 15 minutes.
    pub fn for_browser(
        &self,
        principal: String,
        control: Option<bool>,
        on_withdraw: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Self {
        let grant = control.map(|control| Grant {
            principal,
            control,
            shares: Default::default(),
            until: None,
        });
        Self {
            grant: watch::channel(grant).0,
            on_withdraw: Some(Arc::new(on_withdraw)),
            delegated: true,
            ..self.clone()
        }
    }

    /// Bind a session to its authenticated identity. Return None when membership
    /// is lost and Some(false) for a view-only device. Drop the sender on disconnect.
    pub fn session(
        &self,
        principal: String,
        closed: watch::Receiver<()>,
        writable: impl Fn() -> Option<bool> + Send + Sync + 'static,
    ) -> Context {
        Context {
            policy: self.clone(),
            principal,
            closed,
            writable: Arc::new(writable),
        }
    }

    /// End any live control session on downgrade, or all access on removal.
    pub fn revoke(&self, principal: &str, control_only: bool) {
        let _ = self.observations.set(principal, "no-input");
        if !control_only {
            let _ = self.observations.set(principal, "off");
        }
        self.grant.send_if_modified(|current| {
            if current
                .as_ref()
                .is_some_and(|g| g.principal == principal && (!control_only || g.control))
            {
                *current = None;
                return true;
            }
            false
        });
    }

    /// The owner can hand a single item to an active grantee.
    pub fn share(
        &self,
        principal: &str,
        kind: String,
        data: String,
        permission: impl FnOnce() -> Option<bool>,
    ) -> Result<(), AccessError> {
        let held = self.grant.borrow();
        let grant = held
            .as_ref()
            .filter(|g| g.permits(principal, false))
            .ok_or(AccessError::UnknownDevice)?;
        if permission().is_none() {
            return Err(AccessError::UnknownDevice);
        }
        if !grant.shares.give(&kind, data) {
            return Err(AccessError::InvalidMode);
        }
        Ok(())
    }

    /// Local owner operation. Check live membership while holding the grant lock.
    pub fn access(
        &self,
        principal: String,
        mode: String,
        permission: impl FnOnce() -> Option<bool>,
    ) -> Result<String, AccessError> {
        if mode.starts_with("remember-") {
            return Err(AccessError::InvalidMode);
        }
        self.access_checked(principal, mode, || {
            permission().ok_or(AccessError::UnknownDevice)
        })
    }

    /// Serialize the machine owner's persistent choice and the live grant.
    /// The callback validates the named device and commits the change under
    /// the grant lock. A failed write cannot grant new access. Downgrading
    /// wakes the previous video stream without tearing down chat.
    pub fn access_checked(
        &self,
        principal: String,
        mode: String,
        permission: impl FnOnce() -> Result<bool, AccessError>,
    ) -> Result<String, AccessError> {
        let remember = matches!(mode.as_str(), "remember-view" | "remember-control");
        if remember && !self.delegated {
            return Err(AccessError::InvalidMode);
        }
        if !remember
            && !matches!(
                mode.as_str(),
                "status" | "view" | "control" | "admin" | "off"
            )
        {
            let writable = permission()?;
            if mode == "input" && !writable {
                return Err(AccessError::WatchOnly);
            }
            return self.observations.set(&principal, &mode);
        }
        let grants = &self.grant;
        let mut result = Err(AccessError::UnknownDevice);
        grants.send_if_modified(|current| {
            let can_write = match permission() {
                Ok(value) => value,
                Err(error) => {
                    result = Err(error);
                    if mode == "off" && current.as_ref().is_some_and(|g| g.principal == principal) {
                        *current = None;
                        return true;
                    }
                    return false;
                }
            };
            if matches!(mode.as_str(), "admin" | "control" | "remember-control") && !can_write {
                result = Err(AccessError::WatchOnly);
                return false;
            }
            let mine = current.as_ref().filter(|g| g.permits(&principal, false));
            match mode.as_str() {
                "status" => {
                    result = Ok(match mine {
                        Some(g) => self.mode(g),
                        None => "off",
                    }
                    .into());
                    false
                }
                "off" => {
                    let _ = self.observations.set(&principal, "off");
                    result = Ok(mode);
                    if mine.is_none() {
                        return false;
                    }
                    *current = None;
                    true
                }
                "view" | "control" | "admin" | "remember-view" | "remember-control" => {
                    let control = !matches!(mode.as_str(), "view" | "remember-view");
                    if remember && mine.is_some_and(|g| g.until.is_none() && g.control == control) {
                        result = Ok(if control { "control" } else { "view" }.into());
                        return false;
                    }
                    *current = Some(Grant {
                        shares: Default::default(),
                        principal,
                        control,
                        until: (!remember && mode != "admin").then(|| {
                            tokio::time::Instant::now() + std::time::Duration::from_secs(900)
                        }),
                    });
                    result = Ok(mode.strip_prefix("remember-").unwrap_or(&mode).to_string());
                    true
                }
                _ => {
                    result = Err(AccessError::InvalidMode);
                    false
                }
            }
        });
        result
    }

    fn mode(&self, g: &Grant) -> &'static str {
        if self.delegated && g.until.is_none() {
            if g.control { "control" } else { "view" }
        } else {
            g.mode()
        }
    }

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
pub struct Context {
    policy: Policy,
    writable: Arc<dyn Fn() -> Option<bool> + Send + Sync>,
    principal: String,
    closed: watch::Receiver<()>,
}

impl Context {
    pub fn principal(&self) -> &str {
        &self.principal
    }
    pub fn closed(&self) -> watch::Receiver<()> {
        self.closed.clone()
    }
    pub fn configuration(&self) -> anyhow::Result<RTCConfiguration> {
        configuration(&self.policy.socket.with_file_name("desktop-ice.json"))
    }
}

#[plexus::activation]
pub mod desktop {
    use super::*;
    use futures::{Stream, stream};

    pub struct PermissionReport {
        pub device: String,
        pub permission: String,
    }

    pub struct Element {
        pub id: String,
        pub parent: String,
        pub role: String,
        pub name: String,
    }
    pub struct Controller {
        pub principal: String,
        pub paused: bool,
        pub seconds: u32,
    }
    pub struct Frame {
        pub revision: u64,
        pub age_ms: u64,
        pub width: u32,
        pub height: u32,
        pub source_width: u32,
        pub source_height: u32,
        pub jpeg_base64: String,
    }
    pub struct Change {
        pub revision: u64,
        pub source_width: u32,
        pub source_height: u32,
    }

    pub struct Answer {
        pub request: String,
        pub mode: String,
        pub sdp: String,
    }

    pub enum DesktopError {
        Denied,
        InvalidOffer,
        InvalidInput,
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

        /// Independent, currently enabled permissions for this caller.
        pub fn permissions(&self) -> Result<Vec<String>, DesktopError> {
            let ctx = self.context.as_ref().ok_or(DesktopError::Denied)?;
            if (ctx.writable)().is_none() || ctx.closed.has_changed().unwrap_or(true) {
                return Err(DesktopError::Denied);
            }
            Ok(ctx
                .policy
                .observations
                .set(&ctx.principal, "observations")
                .map_err(|_| DesktopError::Denied)?
                .split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect())
        }
        /// Read or manage the current automation grant. Mutations require its exact key.
        pub fn supervise(
            &self,
            action: String,
            expected: String,
        ) -> Result<Controller, DesktopError> {
            let ctx = self.context.as_ref().ok_or(DesktopError::Denied)?;
            ctx.policy.observations.supervise(ctx, &action, &expected)
        }
        /// List accessible desktop windows.
        pub async fn windows(&self) -> Result<Vec<Element>, DesktopError> {
            semantic::call(
                self.context.as_ref().ok_or(DesktopError::Denied)?,
                "windows",
                None,
            )
            .await
        }
        /// Read the bounded accessibility tree, excluding password entries.
        pub async fn inspect(&self) -> Result<Vec<Element>, DesktopError> {
            semantic::call(
                self.context.as_ref().ok_or(DesktopError::Denied)?,
                "inspect",
                None,
            )
            .await
        }
        /// Focus an accessible element.
        pub async fn focus(&self, id: String) -> Result<(), DesktopError> {
            semantic::call(
                self.context.as_ref().ok_or(DesktopError::Denied)?,
                "focus",
                Some(id),
            )
            .await
            .map(|_| ())
        }
        /// Invoke the default action of a current accessible element.
        pub async fn activate(&self, id: String) -> Result<(), DesktopError> {
            semantic::call(
                self.context.as_ref().ok_or(DesktopError::Denied)?,
                "activate",
                Some(id),
            )
            .await
            .map(|_| ())
        }
        /// Move the pointer in source pixels.
        pub async fn pointer(&self, x: u32, y: u32) -> Result<(), DesktopError> {
            actions::run(
                self.context.as_ref().ok_or(DesktopError::Denied)?,
                actions::Action::Point(x, y, 0, 0),
            )
            .await
        }
        /// Click at the source pixel with the left, right or middle button.
        pub async fn click(
            &self,
            x: u32,
            y: u32,
            button: Option<String>,
        ) -> Result<(), DesktopError> {
            let mask = match button.as_deref().unwrap_or("left") {
                "left" => 1,
                "right" => 4,
                "middle" => 2,
                _ => return Err(DesktopError::InvalidInput),
            };
            actions::run(
                self.context.as_ref().ok_or(DesktopError::Denied)?,
                actions::Action::Point(x, y, mask, 0),
            )
            .await
        }
        /// Positive steps scroll down. Coordinates are source pixels.
        pub async fn scroll(&self, x: u32, y: u32, steps: i32) -> Result<(), DesktopError> {
            actions::run(
                self.context.as_ref().ok_or(DesktopError::Denied)?,
                actions::Action::Point(x, y, 0, steps),
            )
            .await
        }
        /// Press and release one named key.
        pub async fn keyboard(&self, key: String) -> Result<(), DesktopError> {
            if key.contains(',') {
                return Err(DesktopError::InvalidInput);
            }
            actions::run(
                self.context.as_ref().ok_or(DesktopError::Denied)?,
                actions::Action::Keys(key),
            )
            .await
        }
        /// Press and release a chord such as ctrl,s.
        pub async fn hotkey(&self, keys: String) -> Result<(), DesktopError> {
            actions::run(
                self.context.as_ref().ok_or(DesktopError::Denied)?,
                actions::Action::Keys(keys),
            )
            .await
        }
        /// Type printable ASCII, tabs and newlines using the native keyboard.
        pub async fn type_(&self, text: String) -> Result<(), DesktopError> {
            actions::run(
                self.context.as_ref().ok_or(DesktopError::Denied)?,
                actions::Action::Text(text),
            )
            .await
        }
        /// Wait up to 30 seconds for a newer visual revision.
        pub async fn wait_for_change(&self, after: u64) -> Result<Option<Change>, DesktopError> {
            let ctx = self.context.as_ref().ok_or(DesktopError::Denied)?;
            let mut sub = ctx.policy.observations.subscribe(ctx, "changes")?;
            // A quiet screen is a successful poll. Cancellation and capture
            // failure are reported by next(), including during the wait.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            loop {
                match tokio::time::timeout_at(deadline, sub.next()).await {
                    Ok(result) => {
                        let change = result?.change();
                        if change.revision > after {
                            return Ok(Some(change));
                        }
                    }
                    Err(_) => {
                        sub.check()?;
                        return Ok(None);
                    }
                }
            }
        }

        /// Crop source pixels before scaling. Up to 400000 pixels per request.
        pub async fn region(
            &self,
            x: u32,
            y: u32,
            width: u32,
            height: u32,
        ) -> Result<Frame, DesktopError> {
            let ctx = self.context.as_ref().ok_or(DesktopError::Denied)?;
            ctx.policy.observations.region(ctx, x, y, width, height).await
        }

        /// Wait for a fresh sample from the selected native desktop.
        pub async fn snapshot(&self) -> Result<Frame, DesktopError> {
            let ctx = self.context.as_ref().ok_or(DesktopError::Denied)?;
            let mut subscription = ctx.policy.observations.subscribe(ctx, "observe")?;
            let sample = tokio::time::timeout(Duration::from_secs(45), subscription.next())
                .await
                .map_err(|_| DesktopError::Unavailable)??;
            Ok(sample.frame())
        }

        /// Send the newest changed frame, coalescing updates for slow readers.
        pub fn observe(
            &self,
        ) -> Result<impl Stream<Item = Result<Frame, DesktopError>>, DesktopError> {
            let ctx = self.context.as_ref().ok_or(DesktopError::Denied)?;
            let sub = ctx.policy.observations.subscribe(ctx, "observe")?;
            Ok(stream::unfold(sub, |mut sub| async move {
                let frame = sub.next().await.map(|sample| sample.frame());
                Some((frame, sub))
            }))
        }

        /// Changes carry geometry and revision only, never screen contents.
        pub fn changes(
            &self,
        ) -> Result<impl Stream<Item = Result<Change, DesktopError>>, DesktopError> {
            let ctx = self.context.as_ref().ok_or(DesktopError::Denied)?;
            let sub = ctx.policy.observations.subscribe(ctx, "changes")?;
            Ok(stream::unfold(sub, |mut sub| async move {
                let event = sub.next().await.map(|sample| sample.change());
                Some((event, sub))
            }))
        }

        /// Latest retained sample at least ago_ms old, scoped to this grant.
        pub fn recall(&self, ago_ms: u32) -> Result<Option<Frame>, DesktopError> {
            let ctx = self.context.as_ref().ok_or(DesktopError::Denied)?;
            ctx.policy.observations.recall(ctx, ago_ms)
        }

        /// The node identifies the caller from the sealed channel alone.
        pub fn access(&self) -> Result<PermissionReport, DesktopError> {
            let ctx = self.context.as_ref().ok_or(DesktopError::Denied)?;
            let grants = ctx.policy.grant.borrow();
            let writable = (ctx.writable)().ok_or(DesktopError::Denied)?;
            let permission = grants
                .as_ref()
                .filter(|g| g.permits(&ctx.principal, false) && (writable || !g.control))
                .map_or("off", |g| ctx.policy.mode(g));
            Ok(PermissionReport {
                device: ctx.principal.clone(),
                permission: permission.into(),
            })
        }

        /// Surrender only the calling device's own access.
        pub fn revoke(&self) -> Result<(), DesktopError> {
            let ctx = self.context.as_ref().ok_or(DesktopError::Denied)?;
            let mut saved = true;
            ctx.policy
                .observations
                .set(&ctx.principal, "off")
                .map_err(|_| DesktopError::Unavailable)?;
            ctx.policy.grant.send_if_modified(|current| {
                saved = ctx
                    .policy
                    .on_withdraw
                    .as_ref()
                    .is_none_or(|persist| persist());
                if current
                    .as_ref()
                    .is_some_and(|g| g.principal == ctx.principal)
                {
                    *current = None;
                    return true;
                }
                false
            });
            if !saved {
                return Err(DesktopError::Unavailable);
            }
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
            let writable = (ctx.writable)().ok_or(DesktopError::Denied)?;
            if control && !writable {
                return Err(DesktopError::Denied);
            }
            let mut grant = ctx.policy.grant.subscribe();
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
                .policy
                .slot
                .clone()
                .try_acquire_owned()
                .map_err(|_| DesktopError::Busy)?;
            if request.len() != 36 || uuid::Uuid::parse_str(&request).is_err() {
                return Err(DesktopError::InvalidOffer);
            }
            let path = ctx.policy.socket.clone();
            let source = Source::resolve(&path, std::env::var_os("RELAY_DESKTOP_PROVIDER"))
                .map_err(|_| DesktopError::Unavailable)?;
            let config = configuration(&path.with_file_name("desktop-ice.json"))
                .map_err(|_| DesktopError::Unavailable)?;
            let native = sdp.lines().any(|line| line.starts_with("m=video "));
            if !native && source.requires_video() {
                return Err(DesktopError::Unavailable);
            }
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
            let observations = ctx.policy.observations.clone();
            let mut closed = ctx.closed.clone();
            let (tx, rx) = mpsc::channel(1);
            tokio::spawn(async move {
                let slot = Arc::new(slot);
                let _viewer = observations.viewer(control);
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
                        if let Err(error) = source
                            .serve(link.channel, control, video, slot.clone(), observations)
                            .await
                        {
                            eprintln!("locus desktop session ended ({error})");
                        }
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
    async fn browser_limits_are_separate_and_the_capture_slot_is_shared() {
        let host = Policy::default();
        let view = host.for_browser("ada".into(), Some(false), || true);
        let control = host.for_browser("bea".into(), Some(true), || true);
        let (_tx, closed) = watch::channel(());
        let connect = |policy: &Policy, id: &str| {
            desktop::Desktop::new(Some(
                policy.session(id.into(), closed.clone(), || Some(true)),
            ))
        };
        let ada = connect(&view, "ada");
        let bea = connect(&control, "bea");
        assert_eq!(ada.access().unwrap().permission, "view");
        assert_eq!(bea.access().unwrap().permission, "control");
        assert_eq!(connect(&view, "bea").access().unwrap().permission, "off");
        assert!(matches!(
            ada.open("".into(), "control".into(), "".into()),
            Err(desktop::DesktopError::Denied)
        ));
        let _holder = view.slot.clone().try_acquire_owned().unwrap();
        assert!(control.slot.clone().try_acquire_owned().is_err());
        ada.revoke().unwrap();
        assert_eq!(ada.access().unwrap().permission, "off");
        assert_eq!(bea.access().unwrap().permission, "control");
        assert_eq!(connect(&host, "ada").access().unwrap().permission, "off");
    }

    #[tokio::test]
    async fn changing_the_limit_interrupts_only_this_video_and_preserves_a_live_chat() {
        let host = Policy::default();
        let first = host.for_browser("one".into(), Some(false), || true);
        let second = host.for_browser("two".into(), Some(true), || true);
        let mut changes = first.grant.subscribe();
        let other = second.grant.subscribe();
        let (_tx, closed) = watch::channel(());
        let browser =
            desktop::Desktop::new(Some(first.session("one".into(), closed, || Some(true))));
        let change = |mode: &str| first.access_checked("one".into(), mode.into(), || Ok(true));
        assert_eq!(change("remember-control").unwrap(), "control");
        assert!(changes.has_changed().unwrap());
        changes.borrow_and_update();
        assert_eq!(browser.access().unwrap().permission, "control");
        assert_eq!(change("remember-control").unwrap(), "control");
        assert!(!changes.has_changed().unwrap());
        assert_eq!(change("remember-view").unwrap(), "view");
        assert!(changes.has_changed().unwrap());
        assert_eq!(browser.access().unwrap().permission, "view");
        browser.revoke().unwrap();
        assert_eq!(browser.access().unwrap().permission, "off");
        assert!(!other.has_changed().unwrap());
        assert!(matches!(
            host.access_checked("one".into(), "remember-control".into(), || Ok(true)),
            Err(AccessError::InvalidMode)
        ));
    }

    #[tokio::test]
    async fn replacement_revokes_old_access_and_drops_pending_transfers() {
        let policy = Policy::default();
        let (_connected, closed) = watch::channel(());
        let session = |id: &str| {
            desktop::Desktop::new(Some(
                policy.session(id.into(), closed.clone(), || Some(true)),
            ))
        };
        let ada = session("ada");
        let bea = session("bea");
        let grant = |id: &str| {
            policy
                .access(id.into(), "control".into(), || Some(true))
                .unwrap()
        };
        grant("ada");
        let mut changes = policy.grant.subscribe();
        policy
            .share("ada", "clipboard".into(), "YWJj".into(), || Some(true))
            .unwrap();
        assert_eq!(ada.access().unwrap().permission, "control");
        grant("bea");
        assert!(changes.has_changed().unwrap());
        changes.borrow_and_update();
        assert_eq!(ada.access().unwrap().permission, "off");
        assert!(
            changes
                .borrow()
                .as_ref()
                .unwrap()
                .shares
                .read("clipboard", false)
                .unwrap()
                .is_none()
        );
        ada.revoke().unwrap();
        assert!(!changes.has_changed().unwrap());
        assert_eq!(bea.access().unwrap().permission, "control");
        policy.revoke("bea", true);
        assert!(changes.has_changed().unwrap());
        assert_eq!(bea.access().unwrap().permission, "off");
    }

    #[tokio::test]
    async fn live_permissions_gate_existing_sessions() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let policy = Policy::default();
        let (_connected, closed) = watch::channel(());
        let member = Arc::new(AtomicBool::new(true));
        let current = member.clone();
        let session = desktop::Desktop::new(Some(policy.session("a".into(), closed, move || {
            current.load(Ordering::SeqCst).then_some(false)
        })));
        for mode in ["control", "admin"] {
            assert_eq!(
                policy.access("a".into(), mode.into(), || Some(false)),
                Err(AccessError::WatchOnly)
            );
        }
        policy
            .access("a".into(), "view".into(), || Some(false))
            .unwrap();
        assert_eq!(session.access().unwrap().permission, "view");
        assert!(matches!(
            session.open(String::new(), "control".into(), String::new()),
            Err(desktop::DesktopError::Denied)
        ));
        member.store(false, Ordering::SeqCst);
        assert!(matches!(
            session.access(),
            Err(desktop::DesktopError::Denied)
        ));
        assert!(matches!(
            session.open(String::new(), "view".into(), String::new()),
            Err(desktop::DesktopError::Denied)
        ));
    }

    #[tokio::test]
    async fn transfer_is_single_use_and_independent() {
        let shares = Shares::default();
        assert!(!shares.give("clipboard", "/w==".into()));
        assert!(shares.give("file", "/w==".into()));
        assert!(shares.read("clipboard", true).unwrap().is_none());
        assert!(shares.give("clipboard", "YWJj".into()));
        assert_eq!(shares.read("file", true).unwrap().as_deref(), Some("/w=="));
        assert!(shares.read("file", true).unwrap().is_none());
        shares.0.lock().unwrap()[0].as_mut().unwrap().0 = tokio::time::Instant::now();
        assert!(shares.read("clipboard", true).unwrap().is_none());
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

/// Mount desktop signaling, TURN and single-use transfer on a per-device server.
/// None exposes the same schema to code generation with access denied.
pub fn mount(server: &mut plexus::Server, context: Option<Context>) {
    transfer::serve(
        transfer::Transfer::new(context.clone()),
        server,
        transfer::Transfer::NAMESPACE,
    );

    turn::serve(
        turn::Turn::new(context.clone()),
        server,
        turn::Turn::NAMESPACE,
    );
    mount_desktop(server, context);
}

/// Mount only the desktop activation for a scoped Axon connection.
pub fn mount_desktop(server: &mut plexus::Server, context: Option<Context>) {
    desktop::serve(
        desktop::Desktop::new(context),
        server,
        desktop::Desktop::NAMESPACE,
    );
}
