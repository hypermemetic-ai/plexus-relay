//! One live peer per daemon. Only the authenticated MLS session can signal it.
//! The owner supplies a private, clipboard-disabled RFB 3.8 server on desktop.sock.
use crate::Group;
use plexus::bytes::Bytes;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::{mpsc, watch},
    time::{sleep_until, timeout},
};
use webrtc::{
    api::{APIBuilder, setting_engine::SettingEngine},
    data::data_channel::DataChannel,
    ice_transport::ice_server::RTCIceServer,
    peer_connection::{
        RTCPeerConnection, configuration::RTCConfiguration,
        peer_connection_state::RTCPeerConnectionState as State,
        policy::ice_transport_policy::RTCIceTransportPolicy,
        sdp::session_description::RTCSessionDescription,
    },
};

// Only the local operator chooses the host's ICE servers. Read at connection
// time to allow credential rotation without keeping secrets in MLS history.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Ice {
    ice_servers: Vec<RTCIceServer>,
    ice_transport_policy: RTCIceTransportPolicy,
}

fn configuration(path: &std::path::Path) -> anyhow::Result<RTCConfiguration> {
    let raw = match std::fs::read(path) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
        Err(e) => return Err(e.into()),
    };
    let ice: Ice = serde_json::from_slice(&raw)?;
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
    Ok(RTCConfiguration {
        ice_servers: ice.ice_servers,
        ice_transport_policy: ice.ice_transport_policy,
        ..Default::default()
    })
}

pub(crate) struct Grant {
    pub principal: String,
    pub control: bool,
    pub until: tokio::time::Instant,
}

pub(crate) struct Policy {
    socket: std::path::PathBuf,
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
    pub fn permits(&self, principal: &str, control: bool) -> bool {
        self.principal == principal
            && (!control || self.control)
            && tokio::time::Instant::now() < self.until
    }
}

pub(crate) struct Context {
    pub group: Arc<Group>,
    pub principal: String,
    pub closed: watch::Receiver<()>,
}

#[plexus::activation]
pub mod desktop {
    use super::*;
    use futures::{Stream, stream};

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
            let mut grant = ctx.group.desktop.grant.subscribe();
            let until = grant
                .borrow_and_update()
                .as_ref()
                .filter(|g| g.permits(&ctx.principal, control))
                .map(|g| g.until)
                .ok_or(DesktopError::Denied)?;
            let slot = ctx
                .group
                .desktop
                .slot
                .clone()
                .try_acquire_owned()
                .map_err(|_| DesktopError::Busy)?;
            if request.len() != 36
                || uuid::Uuid::parse_str(&request).is_err()
                || sdp.len() > 64 * 1024
                || !data_offer(&sdp)
            {
                return Err(DesktopError::InvalidOffer);
            }
            let offer =
                RTCSessionDescription::offer(sdp).map_err(|_| DesktopError::InvalidOffer)?;
            let path = ctx.group.desktop.socket.clone();
            use std::os::unix::fs::FileTypeExt;
            if !path
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_socket())
            {
                return Err(DesktopError::Unavailable);
            }
            let config = configuration(&path.with_file_name("desktop-ice.json"))
                .map_err(|_| DesktopError::Unavailable)?;
            let mut closed = ctx.closed.clone();
            let (tx, rx) = mpsc::channel(1);
            tokio::spawn(async move {
                let _slot = slot;
                let mut settings = SettingEngine::default();
                settings.detach_data_channels();
                settings.set_sctp_max_message_size_can_receive(65536);
                let api = APIBuilder::new().with_setting_engine(settings).build();
                let Ok(peer) = api.new_peer_connection(config).await else {
                    return;
                };
                // Cancellation drops the Unix socket before awaiting peer cleanup.
                tokio::select! {
                    biased;
                    _ = closed.changed() => {},
                    _ = grant.changed() => {},
                    _ = sleep_until(until) => {},
                    _ = tx.closed() => {},
                    _ = run(&peer, offer, request, mode, &tx, &path, control) => {},
                }
                drop(tx);
                let _ = timeout(Duration::from_secs(5), peer.close()).await;
            });
            Ok(stream::unfold(rx, |mut rx| async move {
                rx.recv().await.map(|answer| (answer, rx))
            }))
        }
    }
}

fn data_offer(sdp: &str) -> bool {
    let mut media = sdp.lines().filter(|l| l.starts_with("m="));
    media.next().is_some_and(|m| {
        m.starts_with("m=application ") && m.ends_with(" UDP/DTLS/SCTP webrtc-datachannel")
    }) && media.next().is_none()
        && sdp
            .lines()
            .filter(|l| l.starts_with("a=fingerprint:"))
            .count()
            == 1
        && sdp.lines().any(|l| l.starts_with("a=fingerprint:sha-256 "))
}

async fn run(
    peer: &RTCPeerConnection,
    offer: RTCSessionDescription,
    request: String,
    mode: String,
    tx: &mpsc::Sender<desktop::Answer>,
    path: &std::path::Path,
    control: bool,
) -> anyhow::Result<()> {
    let (opened, mut incoming) = mpsc::channel(1);
    let (lost, mut stopped) = mpsc::channel(1);
    peer.on_peer_connection_state_change(Box::new(move |state| {
        if matches!(state, State::Disconnected | State::Failed | State::Closed) {
            let _ = lost.try_send(());
        }
        Box::pin(async {})
    }));
    peer.on_data_channel(Box::new(move |dc| {
        let opened = opened.clone();
        Box::pin(async move {
            if dc.label() != "rfb"
                || !dc.ordered()
                || dc.max_packet_lifetime().is_some()
                || dc.max_retransmits().is_some()
            {
                let _ = dc.close().await;
                return;
            }
            let weak = Arc::downgrade(&dc);
            dc.on_open(Box::new(move || {
                Box::pin(async move {
                    if let Some(dc) = weak.upgrade()
                        && let Ok(data) = dc.detach().await
                        && opened.try_send(data).is_err()
                    {
                        let _ = dc.close().await;
                    }
                })
            }));
        })
    }));
    let connect = async {
        peer.set_remote_description(offer).await?;
        let answer = peer.create_answer(None).await?;
        let mut gathered = peer.gathering_complete_promise().await;
        peer.set_local_description(answer).await?;
        gathered.recv().await;
        let sdp = peer
            .local_description()
            .await
            .ok_or_else(|| anyhow::anyhow!("no answer"))?
            .sdp;
        tx.send(desktop::Answer { request, mode, sdp })
            .await
            .map_err(|_| anyhow::anyhow!("cancelled"))?;
        let dc = incoming
            .recv()
            .await
            .ok_or_else(|| anyhow::anyhow!("no channel"))?;
        incoming.close();
        let socket = UnixStream::connect(path).await?;
        Ok::<_, anyhow::Error>((dc, socket))
    };
    tokio::select! {
        _ = stopped.recv() => Ok(()),
        result = async {
            let (dc, socket) = timeout(Duration::from_secs(15), connect).await??;
            bridge(&dc, socket, control).await
        } => result,
    }
}

async fn bridge(dc: &DataChannel, socket: UnixStream, control: bool) -> anyhow::Result<()> {
    let (mut screen, mut input) = socket.into_split();
    let display = async {
        let mut buf = [0; 16384];
        loop {
            let n = screen.read(&mut buf).await?;
            if n == 0 {
                return Ok(());
            }
            timeout(Duration::from_secs(5), async {
                while dc.buffered_amount() > 512 * 1024 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                dc.write(&Bytes::copy_from_slice(&buf[..n])).await
            })
            .await??;
        }
    };
    let keyboard = async {
        let mut buf = vec![0; 65536];
        let mut filter = Input::default();
        while let Some((n, text)) = dc.read_message(&mut buf).await? {
            anyhow::ensure!(!text && n > 0);
            let data = filter.accept(&buf[..n], control)?;
            timeout(Duration::from_secs(5), input.write_all(data)).await??;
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
