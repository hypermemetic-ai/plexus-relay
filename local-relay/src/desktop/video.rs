//! RFB is confined to the private provider socket. The browser receives VP8
//! over SRTP and sends only fixed-length key and pointer events over SCTP.
use super::*;
use anyhow::{bail, ensure};
use std::time::Instant;
use tokio::{
    net::unix::OwnedReadHalf,
    sync::{Mutex, Notify},
};

struct Screen {
    width: u16,
    height: u16,
    local_cursor: bool,
    pixels: Mutex<Vec<u8>>,
    changed: Notify,
}

impl Screen {
    fn request(&self, incremental: bool) -> [u8; 10] {
        let [a, b] = self.width.to_be_bytes();
        let [c, d] = self.height.to_be_bytes();
        [3, incremental as u8, 0, 0, 0, 0, a, b, c, d]
    }

    async fn open(socket: &mut UnixStream, local_cursor: bool) -> anyhow::Result<Option<Self>> {
        let mut version = [0; 12];
        socket.read_exact(&mut version).await?;
        if &version == b"VP8 001.000\n" {
            return Ok(None);
        }
        ensure!(&version == b"RFB 003.008\n");
        socket.write_all(&version).await?;
        let mut security = vec![0; socket.read_u8().await? as usize];
        socket.read_exact(&mut security).await?;
        ensure!(security.contains(&1));
        socket.write_u8(1).await?;
        ensure!(socket.read_u32().await? == 0);
        socket.write_u8(1).await?;
        let width = socket.read_u16().await?;
        let height = socket.read_u16().await?;
        let count = usize::from(width) * usize::from(height);
        ensure!(width >= 2 && height >= 2 && count <= 16_777_216);
        let mut format = [0; 16];
        socket.read_exact(&mut format).await?;
        let len = socket.read_u32().await? as usize;
        ensure!(len <= 65536);
        socket.read_exact(&mut vec![0; len]).await?;
        // BGRX, true colour. Viewers need the pointer baked into video.
        socket
            .write_all(&[
                0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0,
            ])
            .await?;
        // During control, ask for a separate cursor (RFC 6143 section 7.8.1)
        // so the video does not trail the browser's local pointer.
        if local_cursor {
            socket
                .write_all(&[2, 0, 0, 2, 0, 0, 0, 0, 255, 255, 255, 17])
                .await?;
        } else {
            socket.write_all(&[2, 0, 0, 1, 0, 0, 0, 0]).await?;
        }
        let screen = Self {
            width,
            height,
            local_cursor,
            pixels: Mutex::new(vec![0; count * 4]),
            changed: Notify::new(),
        };
        socket.write_all(&screen.request(false)).await?;
        Ok(Some(screen))
    }

    async fn update(&self, reader: &mut OwnedReadHalf, buf: &mut Vec<u8>) -> anyhow::Result<()> {
        loop {
            match reader.read_u8().await? {
                0 => break,
                2 => continue, // Bell
                3 => {
                    reader.read_exact(&mut [0; 3]).await?;
                    let n = reader.read_u32().await? as usize;
                    ensure!(n <= 1_048_576);
                    buf.resize(n, 0);
                    reader.read_exact(buf).await?;
                }
                _ => bail!("unexpected local framebuffer message"),
            }
        }
        reader.read_u8().await?;
        let rects = reader.read_u16().await?;
        let stride = self.width as usize * 4;
        // A snapshot must never contain half of a multi-rectangle update.
        let mut pixels = self.pixels.lock().await;
        let mut changed = false;
        for _ in 0..rects {
            let x = reader.read_u16().await? as usize;
            let y = reader.read_u16().await? as usize;
            let w = reader.read_u16().await? as usize;
            let h = reader.read_u16().await? as usize;
            let encoding = reader.read_i32().await?;
            if self.local_cursor && encoding == -239 {
                // Cursor pixels plus one mask bit per pixel, padded per row.
                // x/y are the hotspot, not a screen destination.
                ensure!(w <= 512 && h <= 512);
                buf.resize((w * 4 + w.div_ceil(8)) * h, 0);
                reader.read_exact(buf).await?;
                continue;
            }
            changed = true;
            ensure!(
                encoding == 0
                    && w > 0
                    && h > 0
                    && x + w <= self.width as usize
                    && y + h <= self.height as usize
            );
            if w == self.width as usize {
                reader
                    .read_exact(&mut pixels[y * stride..(y + h) * stride])
                    .await?;
                continue;
            }
            buf.resize(w * h * 4, 0);
            reader.read_exact(buf).await?;
            for (i, row) in buf.chunks_exact(w * 4).enumerate() {
                let at = (y + i) * stride + x * 4;
                pixels[at..at + row.len()].copy_from_slice(row);
            }
        }
        if changed {
            self.changed.notify_one();
        }
        Ok(())
    }
}

const FRAME_PERIOD: Duration = Duration::from_nanos(1_000_000_000 / 60);

// Keep RTP timestamps on the 60 Hz grid despite timer and capture jitter.
// After a missed period restart from the current frame without catching up.
fn frame_time(scheduled: Instant, start: Instant) -> (Instant, bool) {
    if start.saturating_duration_since(scheduled) < FRAME_PERIOD {
        (scheduled, true)
    } else {
        (start, false)
    }
}

#[test]
fn frame_clock_absorbs_jitter_and_resets_after_a_pause() {
    let first = Instant::now();
    let mut next = first;
    for _ in 0..60 {
        let (stamp, moving) = frame_time(next, next + Duration::from_millis(2));
        assert!(moving);
        next = stamp + FRAME_PERIOD;
    }
    assert!((next - first).abs_diff(Duration::from_secs(1)) < Duration::from_micros(1));
    let resume = next + Duration::from_millis(500);
    assert_eq!(frame_time(next, resume), (resume, false));
}

// Larger screens have more pixels to convert and compress. Give them
// more workers and a later send deadline within the same frame period.
struct Encoding {
    rate: &'static str,
    filters: &'static str,
    threads: &'static str,
    speed: &'static str,
    key_interval: &'static str,
    idle: Duration,
    send_after: Duration,
}

impl Encoding {
    fn for_screen(width: u16, height: u16) -> Self {
        // Both profiles refresh an idle screen with a keyframe every 15s.
        if u32::from(width) * u32::from(height) > 1_000_000 {
            Self {
                rate: "6M",
                filters: "4",
                threads: "8",
                speed: "-9",
                key_interval: "120",
                idle: Duration::from_millis(125),
                send_after: Duration::from_millis(21),
            }
        } else {
            Self {
                rate: "4M",
                filters: "2",
                threads: "4",
                speed: "12",
                key_interval: "30",
                idle: Duration::from_millis(500),
                send_after: Duration::from_millis(9),
            }
        }
    }
}

// A latest-image buffer coalesces updates while a frame is being encoded.
// Never accumulate a queue of old screen contents behind a slow link.
async fn encode(screen: &Screen, mut track: Video, measure: bool) -> anyhow::Result<()> {
    use std::process::Stdio;
    let profile = Encoding::for_screen(screen.width, screen.height);
    // A socket pair lets the async writer feed full-size desktop frames in
    // larger chunks while FFmpeg reads its blocking stdin.
    let (input, output) = std::os::unix::net::UnixStream::pair()?;
    input.set_nonblocking(true)?;
    let mut raw = UnixStream::from_std(input)?;
    let mut encoder = tokio::process::Command::new("/usr/bin/ffmpeg")
        .args([
            "-nostdin",
            "-loglevel",
            "error",
            "-f",
            "rawvideo",
            "-pix_fmt",
            "bgr0",
            "-video_size",
            &format!("{}x{}", screen.width, screen.height),
            "-framerate",
            "60",
            "-i",
            "pipe:0",
            "-an",
            "-filter_threads",
            profile.filters,
            "-c:v",
            "libvpx",
            "-deadline",
            "realtime",
            "-cpu-used",
            profile.speed,
            "-threads",
            profile.threads,
            "-lag-in-frames",
            "0",
            "-auto-alt-ref",
            "0",
            "-g",
            profile.key_interval,
            "-b:v",
            profile.rate,
            "-minrate",
            profile.rate,
            "-maxrate",
            profile.rate,
            "-bufsize",
            "2M",
            "-pix_fmt",
            "yuv420p",
            "-flush_packets",
            "1",
            "-f",
            "ivf",
            "pipe:1",
        ])
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(output)))
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut compressed = encoder.stdout.take().unwrap();
    let mut first = true;
    let mut meter = measure.then(|| Meter::new("vp8_encode"));
    let mut transmit = measure.then(|| Meter::new("video_send"));
    // A keyframe can take longer than one refresh. Pace the previous frame
    // while encoding the next one. Reserve capacity before taking a snapshot
    // so a busy network never creates an unbounded backlog of stale frames.
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let compress = async {
        let mut next = tokio::time::Instant::now();
        let mut frame = Vec::new();
        loop {
            sleep_until(next).await;
            if first {
                screen.changed.notified().await;
            } else {
                // Refresh a static image so packet loss cannot freeze it indefinitely.
                let _ = timeout(profile.idle, screen.changed.notified()).await;
            }
            let slot = tx.reserve().await?;
            let start = Instant::now();
            let (timestamp, moving) = frame_time(next.into_std(), start);
            next = (timestamp + FRAME_PERIOD).into();
            frame.clone_from(&*screen.pixels.lock().await);
            raw.write_all(&frame).await?;
            if first {
                let mut header = [0; 32];
                compressed.read_exact(&mut header).await?;
                ensure!(&header[..4] == b"DKIF" && &header[8..12] == b"VP80");
                first = false;
            }
            let len = compressed.read_u32_le().await? as usize;
            ensure!(len > 0 && len <= 16 * 1024 * 1024);
            compressed.read_u64_le().await?;
            let mut data = vec![0; len];
            compressed.read_exact(&mut data).await?;
            if let Some(m) = &mut meter {
                m.record(len, start.elapsed());
            }
            slot.send((timestamp, moving, data));
        }
    };
    let transmit_frames = async {
        while let Some((timestamp, moving, data)) = rx.recv().await {
            if moving {
                sleep_until((timestamp + profile.send_after).into()).await;
            }
            let len = data.len();
            let send = Instant::now();
            track.write(data.into(), timestamp).await?;
            if let Some(m) = &mut transmit {
                m.record(len, send.elapsed());
            }
        }
        Ok(())
    };
    tokio::select! { r=compress=>r, r=transmit_frames=>r }
}

fn valid_input(data: &[u8], control: bool) -> bool {
    control && matches!(data, [4, 0..=1, 0, 0, _, _, _, _] | [5, _, _, _, _, _])
}

// A native provider can compress the selected stream before crossing the
// private socket. The same encrypted track, input validation and lease apply.
async fn encoded(
    dc: Channel,
    socket: UnixStream,
    control: bool,
    mut track: Video,
) -> anyhow::Result<()> {
    let (mut reader, mut writer) = socket.into_split();
    let Channel {
        mut receive,
        mut send,
        ..
    } = dc;
    // Only the fast provider understands a normalized pointer. Older browsers
    // keep sending coordinates in the transmitted picture's pixel space.
    if control {
        send.send(Bytes::from_static(b"pointer/1")).await?;
    }
    let frames = async {
        loop {
            let len = reader.read_u32().await? as usize;
            ensure!(len > 0 && len <= 16 * 1024 * 1024);
            let mut data = vec![0; len];
            reader.read_exact(&mut data).await?;
            track.write(data.into(), Instant::now()).await?;
        }
    };
    let input = async {
        while let Some(packet) = receive.next().await {
            let data = packet?;
            ensure!(provider_input(&data, control), "invalid desktop input");
            timeout(Duration::from_secs(5), writer.write_all(&data)).await??;
        }
        Ok(())
    };
    tokio::select! { r=frames=>r, r=input=>r }
}

fn provider_input(data: &[u8], control: bool) -> bool {
    valid_input(data, control) || (control && matches!(data, [0x85, _, _, _, _, _]))
}

#[test]
fn normalized_pointer_is_control_only_and_never_sent_to_rfb() {
    let packet = [0x85, 1, 255, 255, 0, 0];
    assert!(provider_input(&packet, true));
    assert!(!valid_input(&packet, true));
    assert!(!provider_input(&packet, false));
    assert!(!provider_input(&packet[..5], true));
}

pub(super) async fn run(
    dc: Channel,
    mut socket: UnixStream,
    control: bool,
    track: Video,
) -> anyhow::Result<()> {
    // Wayland can wait for local approval after accepting the RFB socket.
    // Leave room for negotiation and the first frame in the browser’s 80s budget.
    let Some(screen) =
        timeout(Duration::from_secs(60), Screen::open(&mut socket, control)).await??
    else {
        return encoded(dc, socket, control, track).await;
    };
    let measure = std::env::var("RELAY_DESKTOP_STATS").as_deref() == Ok("1");
    let (mut reader, writer) = socket.into_split();
    let writer = Mutex::new(writer);
    let Channel {
        mut receive,
        send: _keep_open,
        ..
    } = dc;
    let capture = async {
        let mut meter = measure.then(|| Meter::new("capture"));
        let mut buf = Vec::new();
        loop {
            let start = Instant::now();
            screen.update(&mut reader, &mut buf).await?;
            if let Some(m) = &mut meter {
                m.record(0, start.elapsed());
            }
            writer.lock().await.write_all(&screen.request(true)).await?;
        }
    };
    let input = async {
        let mut meter = measure.then(|| Meter::new("input_write"));
        while let Some(packet) = receive.next().await {
            let data = packet?;
            ensure!(valid_input(&data, control), "invalid desktop input");
            let start = Instant::now();
            timeout(Duration::from_secs(5), writer.lock().await.write_all(&data)).await??;
            if let Some(m) = &mut meter {
                m.record(data.len(), start.elapsed());
            }
        }
        Ok(())
    };
    tokio::select! { r=capture=>r, r=input=>r, r=encode(&screen,track,measure)=>r }
}

#[test]
fn native_input_is_only_key_or_pointer_and_never_view_only() {
    for packet in [&[4, 1, 0, 0, 0, 0, 0, 75][..], &[5, 0, 0, 1, 0, 2]] {
        assert!(valid_input(packet, true));
        assert!(!valid_input(packet, false));
        assert!(!valid_input(&packet[1..], true));
    }
    assert!(!valid_input(&[6, 0, 0, 0, 0, 0, 0, 0], true));
}
