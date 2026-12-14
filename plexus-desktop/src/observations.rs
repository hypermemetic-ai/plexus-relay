//! One sampling clock per computer. Observers never receive input handles.
use super::{
    AccessError, Context,
    desktop::{Change, DesktopError, Frame},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::watch, time::Instant};

const PERIOD: Duration = Duration::from_millis(500);
const WINDOW: Duration = Duration::from_secs(30);
const TTL: Duration = Duration::from_secs(900);
const BUDGET: usize = 8 * 1024 * 1024;

struct Grant {
    since: Instant,
    // Dropping this sender invalidates streams even on immediate regrant.
    cancel: watch::Sender<()>,
}
#[derive(Default)]
struct State {
    grants: HashMap<(String, String), Grant>,
    latest: Option<Arc<Sample>>,
    history: VecDeque<Arc<Sample>>,
    revision: u64,
    last_attempt: Option<Instant>,
    running: bool,
}
impl State {
    // An abandoned stream may still own a tick receiver after revocation.
    // Only subscriptions to current, unexpired grants justify capture.
    fn active(&self) -> bool {
        self.grants
            .values()
            .any(|g| g.cancel.receiver_count() > 0 && Instant::now() < g.since + TTL)
    }

    fn prune(&mut self) {
        let now = Instant::now();
        self.grants.retain(|_, g| now < g.since + TTL);
        let oldest = self
            .grants
            .iter()
            .filter(|((_, right), _)| right == "recall")
            .map(|(_, g)| g.since)
            .min();
        self.history
            .retain(|s| oldest.is_some_and(|t| s.at >= t && now < s.at + WINDOW));
    }
}
pub(super) struct Sample {
    at: Instant,
    revision: u64,
    width: u32,
    height: u32,
    source_width: u32,
    source_height: u32,
    jpeg: Vec<u8>,
}
impl Sample {
    pub(super) fn frame(&self) -> Frame {
        Frame {
            revision: self.revision,
            age_ms: self.at.elapsed().as_millis() as u64,
            width: self.width,
            height: self.height,
            source_width: self.source_width,
            source_height: self.source_height,
            jpeg_base64: STANDARD.encode(&self.jpeg),
        }
    }
    pub(super) fn change(&self) -> Change {
        Change {
            revision: self.revision,
            source_width: self.source_width,
            source_height: self.source_height,
        }
    }
}

#[derive(Clone)]
pub(super) struct Hub {
    state: Arc<Mutex<State>>,
    tick: watch::Sender<()>,
    pub(super) capture: Arc<Mutex<()>>,
}
impl Default for Hub {
    fn default() -> Self {
        Self {
            state: Default::default(),
            tick: watch::channel(()).0,
            capture: Default::default(),
        }
    }
}
impl Hub {
    pub(super) fn set(&self, id: &str, mode: &str) -> Result<String, AccessError> {
        let mut state = self.state.lock().unwrap();
        state.prune();
        if mode == "off" {
            state.grants.retain(|(p, _), _| p != id);
        } else if mode == "observations" {
            return Ok(["observe", "changes", "recall"]
                .into_iter()
                .filter(|r| state.grants.contains_key(&(id.into(), r.to_string())))
                .collect::<Vec<_>>()
                .join(","));
        } else {
            let right = mode.strip_prefix("no-").unwrap_or(mode);
            if !matches!(right, "observe" | "changes" | "recall") {
                return Err(AccessError::InvalidMode);
            }
            let key = (id.into(), right.into());
            if mode == right {
                state.grants.insert(
                    key,
                    Grant {
                        since: Instant::now(),
                        cancel: watch::channel(()).0,
                    },
                );
            } else {
                state.grants.remove(&key);
            }
        }
        state.prune();
        Ok(mode.into())
    }
    pub(super) fn subscribe(
        &self,
        ctx: &Context,
        right: &str,
    ) -> Result<Subscription, DesktopError> {
        if (ctx.writable)().is_none() || ctx.closed.has_changed().unwrap_or(true) {
            return Err(DesktopError::Denied);
        }
        let (cancel, until) = {
            let mut state = self.state.lock().unwrap();
            state.prune();
            let g = state
                .grants
                .get(&(ctx.principal.clone(), right.into()))
                .ok_or(DesktopError::Denied)?;
            (g.cancel.subscribe(), g.since + TTL)
        };
        let source = super::Source::resolve(
            &ctx.policy.socket,
            std::env::var_os("RELAY_DESKTOP_PROVIDER"),
        )
        .map_err(|_| DesktopError::Unavailable)?;
        if !source.requires_video() {
            return Err(DesktopError::Unavailable);
        }
        let mut state = self.state.lock().unwrap();
        if cancel.has_changed().unwrap_or(true) || Instant::now() >= until {
            return Err(DesktopError::Denied);
        }
        let tick = self.tick.subscribe();
        if !state.running {
            state.running = true;
            let hub = self.clone();
            let slot = ctx.policy.slot.clone();
            tokio::task::spawn_blocking(move || super::video::sample_native(hub, slot));
        }
        Ok(Subscription {
            ctx: ctx.clone(),
            tick,
            cancel,
            until,
            start: Instant::now(),
            last: None,
        })
    }
    pub(super) fn recall(&self, ctx: &Context, ago_ms: u32) -> Result<Option<Frame>, DesktopError> {
        if (ctx.writable)().is_none() || ctx.closed.has_changed().unwrap_or(true) {
            return Err(DesktopError::Denied);
        }
        let mut state = self.state.lock().unwrap();
        state.prune();
        let grant = state
            .grants
            .get(&(ctx.principal.clone(), "recall".into()))
            .ok_or(DesktopError::Denied)?;
        let age = Duration::from_millis(ago_ms.into());
        let sample = state
            .history
            .iter()
            .rev()
            .find(|sample| sample.at >= grant.since && sample.at.elapsed() >= age)
            .cloned();
        drop(state);
        Ok(sample.map(|s| s.frame()))
    }
    pub(super) fn wanted(&self) -> bool {
        self.tick.receiver_count() > 0 && self.state.lock().unwrap().active()
    }
    pub(super) fn finish_if_idle(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        state.prune();
        if self.tick.receiver_count() > 0 && state.active() {
            return false;
        }
        state.latest = None;
        state.history.clear();
        state.last_attempt = None;
        state.running = false;
        true
    }
    pub(super) fn failed(&self) {
        let mut state = self.state.lock().unwrap();
        state.latest = None;
        state.history.clear();
        // Never retry a rejected screen selection on behalf of an old stream.
        for grant in state.grants.values_mut() {
            grant.cancel = watch::channel(()).0;
        }
        self.tick.send_replace(());
    }
    pub(super) fn due(&self) -> Option<Instant> {
        if !self.wanted() {
            return None;
        }
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        if state.last_attempt.is_some_and(|t| now < t + PERIOD) {
            return None;
        }
        state.last_attempt = Some(now);
        Some(now)
    }
    pub(super) fn publish(&self, at: Instant, w: u32, h: u32, rgba: &[u8]) {
        if !self.wanted() || at.elapsed() >= PERIOD {
            return;
        }
        let Some((width, height, jpeg)) = encode(w, h, rgba) else {
            self.failed();
            return;
        };
        let mut state = self.state.lock().unwrap();
        state.prune();
        if !state.active()
            || at.elapsed() >= WINDOW
            || state.latest.as_ref().is_some_and(|s| s.at >= at)
        {
            return;
        }
        if state
            .latest
            .as_ref()
            .is_none_or(|s| (s.source_width, s.source_height) != (w, h) || s.jpeg != jpeg)
        {
            state.revision += 1;
        }
        let sample = Arc::new(Sample {
            at,
            revision: state.revision,
            width,
            height,
            source_width: w,
            source_height: h,
            jpeg,
        });
        state.latest = Some(sample.clone());
        if state
            .grants
            .iter()
            .any(|((_, r), g)| r == "recall" && at >= g.since)
        {
            state.history.push_back(sample);
            while state.history.iter().map(|s| s.jpeg.len()).sum::<usize>() > BUDGET {
                state.history.pop_front();
            }
        }
        self.tick.send_replace(());
    }
}

pub(super) struct Subscription {
    ctx: Context,
    tick: watch::Receiver<()>,
    cancel: watch::Receiver<()>,
    until: Instant,
    start: Instant,
    last: Option<u64>,
}
impl Subscription {
    pub(super) async fn next(&mut self) -> Option<Arc<Sample>> {
        loop {
            tokio::select! {biased;
                _=self.cancel.changed()=>return None,
                _=self.ctx.closed.changed()=>return None,
                _=tokio::time::sleep_until(self.until)=>return None,
                _=self.tick.changed()=>{}
            }
            let sample = self.ctx.policy.hub.state.lock().unwrap().latest.clone()?;
            if self.cancel.has_changed().unwrap_or(true)
                || self.ctx.closed.has_changed().unwrap_or(true)
                || Instant::now() >= self.until
                || (self.ctx.writable)().is_none()
            {
                return None;
            }
            if sample.at >= self.start && self.last != Some(sample.revision) {
                self.last = Some(sample.revision);
                return Some(sample);
            }
        }
    }
}

// Bound both dimensions and payload, including room for JSON base64 and MLS.
fn encode(w: u32, h: u32, rgba: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    if !(1..=32768).contains(&w)
        || !(1..=32768).contains(&h)
        || rgba.len() != w as usize * h as usize * 4
    {
        return None;
    }
    let scale = (1440.0 / w as f64).min(900.0 / h as f64).min(1.);
    let mut width = ((w as f64 * scale) as u32).max(1);
    let mut height = ((h as f64 * scale) as u32).max(1);
    loop {
        let mut rgb = Vec::with_capacity((width * height * 3) as usize);
        for y in 0..height {
            for x in 0..width {
                let i = ((y * h / height * w + x * w / width) as usize) * 4;
                rgb.extend_from_slice(&rgba[i..i + 3]);
            }
        }
        let mut jpeg = Vec::new();
        jpeg_encoder::Encoder::new(&mut jpeg, 85)
            .encode(
                &rgb,
                width as u16,
                height as u16,
                jpeg_encoder::ColorType::Rgb,
            )
            .ok()?;
        if jpeg.len() <= 384 * 1024 {
            return Some((width, height, jpeg));
        }
        width = (width / 2).max(1);
        height = (height / 2).max(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn frame(at: Instant) -> Arc<Sample> {
        Arc::new(Sample {
            at,
            revision: 1,
            width: 1,
            height: 1,
            source_width: 1,
            source_height: 1,
            jpeg: vec![1],
        })
    }
    #[test]
    fn history_cannot_cross_approval_boundaries() {
        let hub = Hub::default();
        let policy = crate::Policy::default();
        let (_tx, rx) = watch::channel(());
        let alice = policy.session("alice".into(), rx.clone(), || Some(false));
        let bob = policy.session("bob".into(), rx, || Some(true));
        hub.set("alice", "recall").unwrap();
        hub.state
            .lock()
            .unwrap()
            .history
            .push_back(frame(Instant::now()));
        std::thread::sleep(Duration::from_millis(1));
        hub.set("bob", "recall").unwrap();
        assert!(hub.recall(&bob, 0).unwrap().is_none());
        assert!(hub.recall(&alice, 0).unwrap().is_some());
        assert!(hub.recall(&alice, 30_000).unwrap().is_none());
        hub.set("alice", "off").unwrap();
        assert!(hub.state.lock().unwrap().history.is_empty());
        assert!(hub.recall(&alice, 0).is_err());
    }
    #[test]
    fn expiry_ends_capture_and_prunes_old_samples() {
        let mut state = State::default();
        let (cancel, _receiver) = watch::channel(());
        let since = Instant::now() - WINDOW - Duration::from_secs(1);
        state
            .grants
            .insert(("ada".into(), "recall".into()), Grant { since, cancel });
        state.history.push_back(frame(since));
        state.history.push_back(frame(Instant::now()));
        state.prune();
        assert_eq!(state.history.len(), 1);
        assert!(state.active());
        state.grants.values_mut().next().unwrap().since = Instant::now() - TTL;
        state.prune();
        assert!(!state.active());
        assert!(state.history.is_empty());
    }
    #[test]
    fn bounds_dense_screens_and_refuses_bad_geometry() {
        assert!(encode(0, 0, &[]).is_none());
        assert!(encode(400, 300, &[0; 4]).is_none());
        let mut rgba = vec![0; 1920 * 1080 * 4];
        getrandom::fill(&mut rgba).unwrap();
        let (w, h, data) = encode(1920, 1080, &rgba).unwrap();
        assert!(w <= 1440 && h <= 900 && data.len() <= 384 * 1024);
        assert_eq!(&data[..2], &[255, 216]);
        assert_eq!(&data[data.len() - 2..], &[255, 217]);
    }
}
