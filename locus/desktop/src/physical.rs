//! A paired session owns one worker. Native capture objects never cross threads.
#[cfg(any(windows, target_os = "macos"))]
use crate::platform::Desktop;
#[cfg(target_os = "linux")]
enum Desktop {
    X11(crate::x11::Desktop),
    Wayland(crate::wayland::Desktop),
}

#[cfg(target_os = "linux")]
impl Desktop {
    fn new(control: bool, stopped: impl Fn() -> bool) -> Result<Self> {
        if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            return Ok(Self::Wayland(crate::wayland::Desktop::new(
                control, stopped,
            )?));
        }
        Ok(Self::X11(crate::x11::Desktop::new(control)?))
    }
    fn capture(&mut self) -> Result<(u32, u32, Vec<u8>)> {
        match self {
            Self::X11(d) => d.capture(),
            Self::Wayland(d) => d.capture(),
        }
    }
    fn key(&mut self, sym: u32, down: bool) -> Result<()> {
        match self {
            Self::X11(d) => d.key(sym, down),
            Self::Wayland(d) => d.key(sym, down),
        }
    }
    fn pointer(&mut self, x: u16, y: u16, mask: u8) -> Result<()> {
        match self {
            Self::X11(d) => d.pointer(x, y, mask),
            Self::Wayland(d) => d.pointer(x, y, mask),
        }
    }
}
use crate::observations::ObservationService;
use anyhow::{Result, ensure};
use futures::{SinkExt, StreamExt};
use plexus::{Channel, bytes::Bytes};
use plexus_transport_webrtc::Video;
use std::{
    path::Path,
    time::{Duration, Instant},
};
use vp8_encoder::{Encoder, EncoderConfig, Picture};

pub(super) enum Source {
    Native,
    #[cfg(target_os = "linux")]
    External(crate::external::Source),
}

impl Source {
    pub(super) fn resolve(path: &Path, configured: Option<std::ffi::OsString>) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            // A configured portal or socket owns screen selection. Never switch
            // to a different screen after failure or an OS consent refusal.
            if configured.is_some()
                || !matches!(path.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
                || std::env::var_os("RELAY_DESKTOP_COMMAND_ONLY").is_some()
            {
                return crate::external::Source::resolve(path, configured).map(Self::External);
            }
            ensure!(
                std::env::var_os("WAYLAND_DISPLAY").is_some()
                    || std::env::var_os("DISPLAY").is_some(),
                "no graphical session"
            );
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = path;
            ensure!(configured.is_none(), "unsupported provider");
        }
        Ok(Self::Native)
    }
    pub(super) fn requires_video(&self) -> bool {
        matches!(self, Self::Native)
    }
    pub(super) async fn serve(
        self,
        dc: Channel,
        control: bool,
        video: Option<Video>,
        slot: std::sync::Arc<tokio::sync::OwnedSemaphorePermit>,
        observations: ObservationService,
    ) -> Result<()> {
        #[cfg(target_os = "linux")]
        if let Self::External(source) = self {
            return source.serve(dc, control, video).await;
        }
        let mut track = video.ok_or_else(|| anyhow::anyhow!("VP8 required"))?;
        let Channel {
            mut send,
            mut receive,
            ..
        } = dc;
        let (input, mut events) = tokio::sync::mpsc::channel::<Bytes>(32);
        let (output, mut frames) = tokio::sync::mpsc::channel(1);
        let mut worker = tokio::task::spawn_blocking(move || -> Result<()> {
            // Retain the exclusive slot through input cleanup even if the outer
            // WebRTC task is cancelled while a capture call is still returning.
            let _slot = slot;
            let _capture = observations.capture.lock().unwrap();
            if output.is_closed() {
                return Ok(());
            }
            #[cfg(target_os = "linux")]
            let mut desktop = Desktop::new(control, || output.is_closed())?;
            #[cfg(not(target_os = "linux"))]
            let mut desktop = Desktop::new(control)?;
            // Encoding for slow observers must never hold up video or input.
            let encoder = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
            let mut codec = None;
            let mut next = Instant::now();
            while !output.is_closed() {
                for _ in 0..32 {
                    if output.is_closed() {
                        return Ok(());
                    }
                    let Ok(packet) = events.try_recv() else { break };
                    let Some((w, h, _)) = codec.as_ref() else {
                        continue;
                    };
                    match parse(&packet, control, *w, *h)? {
                        Input::Key(sym, down) => desktop.key(sym, down)?,
                        Input::Pointer(x, y, mask) => desktop.pointer(x, y, mask)?,
                    }
                }
                if next > Instant::now() || output.capacity() == 0 {
                    std::thread::sleep(Duration::from_millis(3));
                    continue;
                }
                let now = Instant::now();
                next = now + Duration::from_millis(66);
                let sample = observations.due();
                let (w, h, rgba) = desktop.capture()?;
                let (width, height, yuv) = convert(w, h, &rgba)?;
                if let Some(at) = sample
                    && let Ok(permit) = encoder.clone().try_acquire_owned()
                {
                    let tap = observations.clone();
                    tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        tap.publish(at, w, h, &rgba);
                    });
                }
                if codec.is_none() {
                    let config = EncoderConfig::new(width, height, 15, 3_000_000)
                        .with_keyframe_interval(Some(45));
                    codec = Some((width, height, Encoder::new(config)?));
                }
                let (cw, ch, enc) = codec.as_mut().unwrap();
                ensure!((*cw, *ch) == (width, height), "display dimensions changed");
                let picture = Picture::from_i420(&yuv, width, height)
                    .ok_or_else(|| anyhow::anyhow!("invalid picture"))?;
                if let Some(frame) = enc.encode(&picture, false)? {
                    if output.blocking_send((now, frame.data)).is_err() {
                        break;
                    }
                }
            }
            Ok(())
        });
        if control {
            send.send(Bytes::from_static(b"pointer/1")).await?;
        }
        loop {
            tokio::select! {
                result=&mut worker=> return result?,
                packet=receive.next()=>{
                    let Some(packet)=packet else {return Ok(())};
                    let packet=packet?;
                    ensure!(control && matches!(packet.len(),6|8));
                    input.try_send(packet).map_err(|_|anyhow::anyhow!("input queue full"))?;
                }
                frame=frames.recv()=>{
                    let Some((time,bytes))=frame else {return worker.await?};
                    track.write(bytes.into(),time).await?;
                }
            }
        }
    }
}

#[derive(Debug, PartialEq)]
enum Input {
    Key(u32, bool),
    Pointer(u16, u16, u8),
}

fn parse(data: &[u8], control: bool, w: u32, h: u32) -> Result<Input> {
    ensure!(control);
    match *data {
        [4, down @ 0..=1, 0, 0, a, b, c, d] => {
            Ok(Input::Key(u32::from_be_bytes([a, b, c, d]), down != 0))
        }
        [kind @ (5 | 0x85), mask @ 0..=127, a, b, c, d] => {
            let coord = |bytes, size: u32| -> Result<u16> {
                let value = u16::from_be_bytes(bytes);
                if kind == 0x85 {
                    return Ok(value);
                }
                ensure!((value as u32) < size);
                Ok((value as u32 * 65535 / (size - 1)) as u16)
            };
            Ok(Input::Pointer(coord([a, b], w)?, coord([c, d], h)?, mask))
        }
        _ => anyhow::bail!("invalid desktop input"),
    }
}

// Nearest-neighbor scaling and BT.601 limited-range I420 in one pass.
fn convert(w: u32, h: u32, data: &[u8]) -> Result<(u32, u32, Vec<u8>)> {
    ensure!(
        (2..=32768).contains(&w)
            && (2..=32768).contains(&h)
            && data.len() == w as usize * h as usize * 4
    );
    let scale = (1280.0 / w as f64).min(800.0 / h as f64).min(1.0);
    let width = (w as f64 * scale) as usize & !1;
    let height = (h as f64 * scale) as usize & !1;
    ensure!(width >= 2 && height >= 2);
    let n = width * height;
    let mut yuv = vec![0; n * 3 / 2];
    for y in (0..height).step_by(2) {
        for x in (0..width).step_by(2) {
            let (mut u, mut v) = (0, 0);
            for dy in 0..2 {
                for dx in 0..2 {
                    let i = 4
                        * ((y + dy) * h as usize / height * w as usize
                            + (x + dx) * w as usize / width);
                    let (r, g, b) = (data[i] as i32, data[i + 1] as i32, data[i + 2] as i32);
                    yuv[(y + dy) * width + x + dx] =
                        (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16) as u8;
                    u += -38 * r - 74 * g + 112 * b;
                    v += 112 * r - 94 * g - 18 * b;
                }
            }
            let j = n + y / 2 * (width / 2) + x / 2;
            yuv[j] = (((u + 512) >> 10) + 128) as u8;
            yuv[j + n / 4] = (((v + 512) >> 10) + 128) as u8;
        }
    }
    Ok((width as u32, height as u32, yuv))
}

// Yield capture to the interactive worker before it opens the device.
// Its frames feed the same subscribers until the WebRTC lease ends.
pub(super) fn sample_native(observations: ObservationService, slot: std::sync::Arc<tokio::sync::Semaphore>) {
    let stop = || !observations.wanted() || slot.available_permits() == 0;
    let capture = || -> Result<()> {
        let Ok(_guard) = observations.capture.try_lock() else {
            return Ok(());
        };
        if stop() {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        let mut desktop = Desktop::new(false, stop)?;
        #[cfg(not(target_os = "linux"))]
        let mut desktop = Desktop::new(false)?;
        while !stop() {
            if let Some(at) = observations.due() {
                let (w, h, rgba) = desktop.capture()?;
                if !stop() {
                    observations.publish(at, w, h, &rgba);
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        Ok(())
    };
    while !observations.finish_if_idle() {
        if !stop() && capture().is_err() && !stop() {
            observations.failed();
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn video_and_control_contract() {
        let (w, h, yuv) = convert(65, 49, &[255; 65 * 49 * 4]).unwrap();
        assert_eq!((w, h), (64, 48));
        assert_eq!((yuv[0], yuv[64 * 48]), (235, 128));
        let mut enc = Encoder::new(EncoderConfig::new(w, h, 15, 500_000)).unwrap();
        let frame = enc
            .encode(&Picture::from_i420(&yuv, w, h).unwrap(), true)
            .unwrap()
            .unwrap();
        assert_eq!(&frame.data[3..6], &[0x9d, 1, 0x2a]);
        assert_eq!(
            parse(&[5, 1, 0, 63, 0, 47], true, w, h).unwrap(),
            Input::Pointer(65535, 65535, 1)
        );
        assert!(parse(&[5, 1, 0, 64, 0, 47], true, w, h).is_err());
        assert!(parse(&[4, 1, 0, 0, 0, 0, 0, 97], false, w, h).is_err());
        assert!(parse(&[0x85, 0, 0, 1, 0, 2], false, w, h).is_err());
    }
}
