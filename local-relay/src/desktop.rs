//! One live peer per daemon. Only the authenticated MLS session can signal it.
//! The owner supplies a private, clipboard-disabled RFB 3.8 server on desktop.sock.
mod video;
use crate::Group;
use futures::{SinkExt, StreamExt};
use plexus::bytes::Bytes;
use plexus::{Channel, Transport};
use plexus_transport_webrtc::{
    RTCConfiguration, RTCIceServer, RTCIceTransportPolicy, Video, raw_listener,
};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::{mpsc, watch},
    time::{sleep_until, timeout},
};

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
            if native && !std::path::Path::new("/usr/bin/ffmpeg").is_file() {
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

// A provider command is configured by the local node service only. No MLS
// parameter can select an executable, destination, display or extra arguments.
enum Source {
    Socket(std::path::PathBuf),
    Wayland(std::path::PathBuf),
}

impl Source {
    fn resolve(
        path: &std::path::Path,
        configured: Option<std::ffi::OsString>,
    ) -> anyhow::Result<Self> {
        use std::os::unix::fs::FileTypeExt;
        match path.symlink_metadata() {
            Ok(meta) => {
                anyhow::ensure!(meta.file_type().is_socket());
                Ok(Self::Socket(path.to_owned()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let provider = std::path::PathBuf::from(
                    configured.ok_or_else(|| anyhow::anyhow!("no provider"))?,
                );
                anyhow::ensure!(provider.is_absolute() && provider.is_file());
                Ok(Self::Wayland(provider))
            }
            Err(e) => Err(e.into()),
        }
    }

    async fn serve(self, dc: Channel, control: bool, video: Option<Video>) -> anyhow::Result<()> {
        let provider = match self {
            Self::Socket(path) => {
                return bridge(dc, UnixStream::connect(path).await?, control, video).await;
            }
            Self::Wayland(provider) => provider,
        };
        // Start only after the authenticated data channel is up. Keep the
        // provider scoped to this call, including while portal approval waits.
        let dir = tempfile::Builder::new()
            .prefix("relay-screen-")
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir()?;
        let path = dir.path().join("screen.sock");
        let mut cmd = tokio::process::Command::new(provider);
        cmd.args(["-rfbport", "-1", "-rfbunixpath"])
            .arg(&path)
            .args(["-SecurityTypes", "None", "-AlwaysShared"])
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        cmd.env(
            "RELAY_DESKTOP_LOCAL_CURSOR",
            if control && video.is_some() { "1" } else { "0" },
        );
        if video.is_some() {
            cmd.env("RELAY_DESKTOP_VIDEO", "vp8/1");
        }
        if !control {
            cmd.args(["-AcceptKeyEvents=0", "-AcceptPointerEvents=0"]);
        }
        let mut child = cmd.spawn()?;
        let ready = async {
            loop {
                anyhow::ensure!(child.try_wait()?.is_none(), "sharing declined");
                match UnixStream::connect(&path).await {
                    Ok(socket) => return Ok::<_, anyhow::Error>(socket),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                        ) =>
                    {
                        tokio::time::sleep(Duration::from_millis(80)).await
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        };
        let socket = timeout(Duration::from_secs(60), ready).await??;
        bridge(dc, socket, control, video).await
    }
}

// Opt-in, local summaries only. Measure the blocked await at the boundary,
// never the time spent waiting for the next user action or screen change.
struct Meter {
    path: &'static str,
    start: std::time::Instant,
    bytes: usize,
    writes: usize,
    blocked: Duration,
    longest: Duration,
}

impl Meter {
    fn new(path: &'static str) -> Self {
        Self {
            path,
            start: std::time::Instant::now(),
            bytes: 0,
            writes: 0,
            blocked: Duration::ZERO,
            longest: Duration::ZERO,
        }
    }
    fn record(&mut self, bytes: usize, elapsed: Duration) {
        self.bytes += bytes;
        self.writes += 1;
        self.blocked += elapsed;
        self.longest = self.longest.max(elapsed);
        if self.start.elapsed() >= Duration::from_secs(5) {
            self.report();
            *self = Self::new(self.path);
        }
    }
    fn report(&mut self) {
        if self.writes == 0 {
            return;
        }
        eprintln!(
            "desktop_stats path={} window_ms={} bytes={} writes={} wait_us={} max_wait_us={}",
            self.path,
            self.start.elapsed().as_millis(),
            self.bytes,
            self.writes,
            self.blocked.as_micros(),
            self.longest.as_micros()
        );
        self.writes = 0;
    }
}

impl Drop for Meter {
    fn drop(&mut self) {
        self.report();
    }
}

async fn bridge(
    dc: Channel,
    socket: UnixStream,
    control: bool,
    video: Option<Video>,
) -> anyhow::Result<()> {
    if let Some(track) = video {
        return video::run(dc, socket, control, track).await;
    }
    let Channel {
        mut send,
        mut receive,
        ..
    } = dc;
    let (mut screen, mut input) = socket.into_split();
    let measure = std::env::var("RELAY_DESKTOP_STATS").as_deref() == Ok("1");
    let display = async {
        let mut meter = measure.then(|| Meter::new("screen_enqueue"));
        let mut buf = [0; 16384];
        loop {
            let n = screen.read(&mut buf).await?;
            if n == 0 {
                return Ok(());
            }
            let start = meter.as_ref().map(|_| std::time::Instant::now());
            timeout(
                Duration::from_secs(5),
                send.send(Bytes::copy_from_slice(&buf[..n])),
            )
            .await??;
            if let (Some(m), Some(t)) = (&mut meter, start) {
                m.record(n, t.elapsed());
            }
        }
    };
    let keyboard = async {
        let mut meter = measure.then(|| Meter::new("rfb_write"));
        let mut filter = Input::default();
        while let Some(frame) = receive.next().await {
            let data = filter.accept(&frame?, control)?;
            if data.is_empty() {
                continue;
            }
            let start = meter.as_ref().map(|_| std::time::Instant::now());
            timeout(Duration::from_secs(5), input.write_all(data)).await??;
            if let (Some(m), Some(t)) = (&mut meter, start) {
                m.record(data.len(), t.elapsed());
            }
        }
        Ok(())
    };
    tokio::select! { r = display => r, r = keyboard => r }
}

// RFB 3.8, None on the private socket, shared session. Only complete standard
// requests pass. Never trust the browser's viewOnly property or SCTP boundaries.
#[derive(Default)]
struct Input {
    pending: Vec<u8>,
    sent: usize,
    greeting: usize,
}

impl Input {
    fn accept(&mut self, bytes: &[u8], control: bool) -> anyhow::Result<&[u8]> {
        self.pending.drain(..self.sent);
        self.sent = 0;
        self.pending.extend_from_slice(bytes);
        loop {
            let data = &self.pending[self.sent..];
            let Some(&kind) = data.first() else { break };
            let len = match self.greeting {
                0 => 12,
                1 | 2 => 1,
                _ => match kind {
                    0 => 20, // SetPixelFormat
                    2 => {
                        if data.len() < 4 {
                            break;
                        }
                        let count = u16::from_be_bytes([data[2], data[3]]) as usize;
                        anyhow::ensure!(count <= 256);
                        4 + 4 * count
                    }
                    3 => 10, // FramebufferUpdateRequest
                    4 if control => 8,
                    5 if control => 6,
                    _ => anyhow::bail!("unsupported desktop input"),
                },
            };
            if data.len() < len {
                break;
            }
            // Only advertise encodings that keep the client input grammar
            // above intact. In particular, no extended keys, fence messages,
            // continuous update commands or clipboard extensions.
            if self.greeting == 3 && kind == 2 {
                let start = self.sent + 4;
                let end = self.sent + len;
                let mut next = start;
                for pos in (start..end).step_by(4) {
                    let encoding =
                        i32::from_be_bytes(self.pending[pos..pos + 4].try_into().unwrap());
                    if matches!(encoding, 0 | 1 | 2 | 5 | 6 | 7 | 16 | 21 | -260 | -239 | -224 | -223 | -256..=-247 | -32..=-23)
                    {
                        self.pending.copy_within(pos..pos + 4, next);
                        next += 4;
                    }
                }
                self.pending[start - 2..start]
                    .copy_from_slice(&(((next - start) / 4) as u16).to_be_bytes());
                self.pending.drain(next..end);
                self.sent = next;
                continue;
            }
            match self.greeting {
                0 => anyhow::ensure!(&data[..len] == b"RFB 003.008\n"),
                1 | 2 => anyhow::ensure!(kind == 1),
                _ => {}
            }
            self.greeting = (self.greeting + 1).min(3);
            self.sent += len;
        }
        Ok(&self.pending[..self.sent])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELLO: &[u8] = b"RFB 003.008\n\x01\x01";
    const KEY: &[u8] = &[4, 1, 0, 0, 0, 0, 0, 75];
    const POINTER: &[u8] = &[5, 1, 0, 2, 0, 3];

    #[test]
    fn filters_extensions_without_losing_the_next_message() {
        let mut input = Input::default();
        input.accept(HELLO, true).unwrap();
        let encodings = b"\x02\0\0\x02\xff\xff\xfe\xc8\0\0\0\x07";
        assert!(input.accept(&encodings[..9], true).unwrap().is_empty());
        let messages = [&encodings[9..], POINTER].concat();
        let expected = [b"\x02\0\0\x01\0\0\0\x07".as_slice(), POINTER].concat();
        assert_eq!(input.accept(&messages, true).unwrap(), expected);
    }

    #[test]
    fn only_complete_messages_cross_the_input_boundary() {
        let mut input = Input::default();
        let messages = [HELLO, &[2, 0, 0, 1, 0, 0, 0, 0], KEY, POINTER].concat();
        let mut seen = Vec::new();
        for byte in &messages {
            seen.extend_from_slice(input.accept(&[*byte], true).unwrap());
        }
        assert_eq!(seen, messages);
        let mut input = Input::default();
        assert_eq!(input.accept(&messages, true).unwrap(), messages);
    }

    #[test]
    fn view_only_rejects_keys_and_pointer_even_after_a_screen_request() {
        for input in [KEY, POINTER] {
            let mut filter = Input::default();
            assert_eq!(filter.accept(HELLO, false).unwrap(), HELLO);
            assert!(
                filter
                    .accept(
                        &[&[3, 0, 0, 0, 0, 0, 0, 1, 0, 1][..], input].concat(),
                        false
                    )
                    .is_err()
            );
        }
    }

    #[test]
    fn even_control_cannot_send_clipboard_extensions_or_exclusive_init() {
        for invalid in [&[6][..], &[255], &[2, 0, 1, 1]] {
            let mut filter = Input::default();
            filter.accept(HELLO, true).unwrap();
            assert!(filter.accept(invalid, true).is_err());
        }
        assert!(
            Input::default()
                .accept(b"RFB 003.008\n\x01\x00", true)
                .is_err()
        );
    }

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
