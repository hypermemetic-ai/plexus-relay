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

struct Crop {
    bounds: (u32, u32, u32, u32),
    since: Instant,
    reply: tokio::sync::oneshot::Sender<Result<Frame, DesktopError>>,
}
struct Grant {
    since: Instant,
    // Dropping this sender invalidates streams even on immediate regrant.
    cancel: watch::Sender<()>,
}
#[derive(Default)]
struct State {
    capture_generation: u64,
    crop: Option<Crop>,
    fingerprint: Option<u64>,
    hashing: std::hash::RandomState,

    grants: HashMap<(String, String), Grant>,
    latest: Option<Arc<Sample>>,
    history: VecDeque<Arc<Sample>>,
    revision: u64,
    last_attempt: Option<Instant>,
    running: bool,
    paused: bool,
    human: bool,
    viewer: bool,
}
pub(super) struct Viewer(ObservationService);
impl Drop for Viewer {
    fn drop(&mut self) {
        let mut s = self.0.state.lock().unwrap();
        s.human = false;
        s.viewer = false;
        if !s.active() {
            s.latest = None;
            s.history.clear();
        }
    }
}
impl State {
    // An abandoned stream may still own a tick receiver after revocation.
    // Only subscriptions to current, unexpired grants justify capture.
    fn active(&self) -> bool {
        self.grants.iter().any(|((_, r), g)| {
            Instant::now() < g.since + TTL
                && ((matches!(r.as_str(), "observe" | "changes") && g.cancel.receiver_count() > 0)
                    || (self.viewer && r == "recall"))
        })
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
pub(super) struct ObservationService {
    state: Arc<Mutex<State>>,
    tick: watch::Sender<()>,
    pub(super) capture: Arc<Mutex<()>>,
}
impl Default for ObservationService {
    fn default() -> Self {
        Self {
            state: Default::default(),
            tick: watch::channel(()).0,
            capture: Default::default(),
        }
    }
}
impl ObservationService {
    pub(super) fn permission(
        &self,
        id: &str,
        right: &str,
    ) -> Result<watch::Receiver<()>, DesktopError> {
        let mut s = self.state.lock().unwrap();
        s.prune();
        if right == "input" && s.paused {
            return Err(DesktopError::Denied);
        }
        s.grants
            .get(&(id.into(), right.into()))
            .map(|g| g.cancel.subscribe())
            .ok_or(DesktopError::Denied)
    }
    // The exclusive desktop slot outlives this guard.
    pub(super) fn viewer(&self, control: bool) -> Viewer {
        let mut s = self.state.lock().unwrap();
        s.viewer = true;
        s.human = control;
        if control {
            // Never leave the displaced controller watching the human type.
            if let Some((owner, _)) = s.grants.keys().find(|(_, r)| r == "input").cloned() {
                s.grants.retain(|(p, _), _| p != &owner);
                s.prune();
            }
        }
        Viewer(self.clone())
    }
    pub(super) fn supervise(
        &self,
        ctx: &Context,
        action: &str,
        expected: &str,
    ) -> Result<super::desktop::Controller, DesktopError> {
        if (ctx.writable)().is_none() || ctx.closed.has_changed().unwrap_or(true) {
            return Err(DesktopError::Denied);
        }
        if action == "takeover"
            && ((ctx.writable)() != Some(true)
                || !ctx
                    .policy
                    .grant
                    .borrow()
                    .as_ref()
                    .is_some_and(|g| g.permits(&ctx.principal, true)))
        {
            return Err(DesktopError::Denied);
        }
        let mut s = self.state.lock().unwrap();
        s.prune();
        if !s
            .grants
            .contains_key(&(ctx.principal.clone(), "supervise".into()))
        {
            return Err(DesktopError::Denied);
        }
        let id = s
            .grants
            .keys()
            .find(|(_, r)| r == "input")
            .map(|(p, _)| p.clone())
            .unwrap_or_default();
        if action != "status" && (id.is_empty() || expected != id) {
            return Err(DesktopError::Denied);
        }
        let key = (id.clone(), "input".to_owned());
        match action {
            "status" => {}
            "pause" | "resume" => {
                s.paused = action == "pause";
                s.grants.get_mut(&key).unwrap().cancel = watch::channel(()).0;
            }
            "revoke" | "takeover" => {
                s.grants.retain(|(p, _), _| p != &id);
                s.prune();
            }
            _ => return Err(DesktopError::InvalidInput),
        }
        let g = s.grants.get(&key);
        Ok(super::desktop::Controller {
            principal: if g.is_some() { id } else { String::new() },
            paused: g.is_some() && s.paused,
            seconds: g
                .map(|g| {
                    (g.since + TTL)
                        .saturating_duration_since(Instant::now())
                        .as_secs() as u32
                })
                .unwrap_or(0),
        })
    }
    pub(super) fn set(&self, id: &str, mode: &str) -> Result<String, AccessError> {
        let mut state = self.state.lock().unwrap();
        state.prune();
        if mode == "off" {
            state.grants.retain(|(p, _), _| p != id);
        } else if mode == "observations" {
            return Ok([
                "observe",
                "changes",
                "recall",
                "input",
                "supervise",
                "inspect",
            ]
            .into_iter()
            .filter(|r| state.grants.contains_key(&(id.into(), r.to_string())))
            .collect::<Vec<_>>()
            .join(","));
        } else {
            let right = mode.strip_prefix("no-").unwrap_or(mode);
            if !matches!(
                right,
                "observe" | "changes" | "recall" | "input" | "supervise" | "inspect"
            ) {
                return Err(AccessError::InvalidMode);
            }
            let key = (id.into(), right.into());
            if mode == right {
                if right == "input" {
                    if state.human {
                        return Err(AccessError::WatchOnly);
                    }
                    state.grants.retain(|(_, r), _| r != "input");
                    state.paused = false;
                }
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
            let observations = self.clone();
            let slot = ctx.policy.slot.clone();
            tokio::task::spawn_blocking(move || super::video::sample_native(observations, slot));
        }
        Ok(Subscription {
            capture_generation: state.capture_generation,
            ctx: ctx.clone(),
            tick,
            cancel,
            until,
            start: Instant::now(),
            last: None,
        })
    }
    pub(super) async fn region(
        &self,
        ctx: &Context,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
    ) -> Result<Frame, DesktopError> {
        if w == 0 || h == 0 || w > 1440 || h > 900 || w * h > 400_000 {
            return Err(DesktopError::InvalidInput);
        }
        let mut sub = self.subscribe(ctx, "observe")?;
        let (reply, rx) = tokio::sync::oneshot::channel();
        {
            let mut state = self.state.lock().unwrap();
            if state.crop.as_ref().is_some_and(|c| !c.reply.is_closed()) {
                return Err(DesktopError::Busy);
            }
            state.crop = Some(Crop {
                bounds: (x, y, w, h),
                since: Instant::now(),
                reply,
            });
        }
        tokio::select! {biased;
            _=sub.cancel.changed()=>Err(sub.interrupted()),
            _=sub.ctx.closed.changed()=>Err(DesktopError::Denied),
            _=tokio::time::sleep_until(sub.until)=>Err(DesktopError::Denied),
            result=tokio::time::timeout(Duration::from_secs(45),rx)=>{
                sub.check()?;
                result.map_err(|_| DesktopError::Unavailable)?.map_err(|_| DesktopError::Unavailable)?
            }
        }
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
        self.state.lock().unwrap().active()
    }
    pub(super) fn finish_if_idle(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        state.prune();
        if state.active() {
            return false;
        }
        state.crop = None;
        state.latest = None;
        state.history.clear();
        state.last_attempt = None;
        state.running = false;
        true
    }
    pub(super) fn failed(&self) {
        let mut state = self.state.lock().unwrap();
        state.capture_generation = state.capture_generation.wrapping_add(1);
        state.crop = None;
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
        // Preserve revision across short snapshot calls without keeping pixels.
        use std::hash::BuildHasher;
        let hash = state.hashing.hash_one((w, h, &jpeg));
        if state.fingerprint != Some(hash) {
            state.fingerprint = Some(hash);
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
        if state.crop.as_ref().is_some_and(|c| c.since <= at) {
            let crop = state.crop.take().unwrap();
            let revision = state.revision;
            drop(state);
            if !crop.reply.is_closed() {
                let _ = crop
                    .reply
                    .send(region_frame(crop.bounds, w, h, rgba, revision, at));
            }
        }
    }
}

fn region_frame(
    (x, y, w, h): (u32, u32, u32, u32),
    sw: u32,
    sh: u32,
    rgba: &[u8],
    revision: u64,
    at: Instant,
) -> Result<Frame, DesktopError> {
    if x >= sw || y >= sh || w > sw - x || h > sh - y {
        return Err(DesktopError::InvalidInput);
    }
    let mut pixels = Vec::with_capacity((w * h * 4) as usize);
    for row in y..y + h {
        let i = ((row * sw + x) * 4) as usize;
        pixels.extend_from_slice(&rgba[i..i + w as usize * 4]);
    }
    let (width, height, jpeg) = encode(w, h, &pixels).ok_or(DesktopError::Unavailable)?;
    Ok(Sample {
        at,
        revision,
        width,
        height,
        source_width: w,
        source_height: h,
        jpeg,
    }
    .frame())
}

pub(super) struct Subscription {
    capture_generation: u64,
    ctx: Context,
    tick: watch::Receiver<()>,
    cancel: watch::Receiver<()>,
    until: Instant,
    start: Instant,
    last: Option<u64>,
}
impl Subscription {
    fn interrupted(&self) -> DesktopError {
        match self.ctx.policy.observations.state.lock() {
            Ok(state) if state.capture_generation == self.capture_generation => {
                DesktopError::Denied
            }
            _ => DesktopError::Unavailable,
        }
    }

    pub(super) fn check(&self) -> Result<(), DesktopError> {
        if self.cancel.has_changed().unwrap_or(true) {
            return Err(self.interrupted());
        }
        if self.ctx.closed.has_changed().unwrap_or(true)
            || Instant::now() >= self.until
            || (self.ctx.writable)().is_none()
        {
            return Err(DesktopError::Denied);
        }
        Ok(())
    }

    pub(super) async fn next(&mut self) -> Result<Arc<Sample>, DesktopError> {
        loop {
            tokio::select! {biased;
                _=self.cancel.changed()=>return Err(self.interrupted()),
                _=self.ctx.closed.changed()=>return Err(DesktopError::Denied),
                _=tokio::time::sleep_until(self.until)=>return Err(DesktopError::Denied),
                changed=self.tick.changed()=>changed.map_err(|_| DesktopError::Unavailable)?
            }
            let sample = self
                .ctx
                .policy
                .observations
                .state
                .lock()
                .map_err(|_| DesktopError::Unavailable)?
                .latest
                .clone();
            self.check()?;
            let sample = sample.ok_or(DesktopError::Unavailable)?;
            if sample.at >= self.start && self.last != Some(sample.revision) {
                self.last = Some(sample.revision);
                return Ok(sample);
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
    #[tokio::test]
    async fn capture_failure_is_distinct_from_a_withdrawn_grant() {
        let policy = crate::Policy::default();
        let observations = &policy.observations;
        let (_tx, rx) = watch::channel(());
        let subscription = || Subscription {
            ctx: policy.session("observer".into(), rx.clone(), || Some(true)),
            tick: observations.tick.subscribe(),
            cancel: observations.permission("observer", "changes").unwrap(),
            capture_generation: observations.state.lock().unwrap().capture_generation,
            until: Instant::now() + TTL,
            start: Instant::now(),
            last: None,
        };
        observations.set("observer", "changes").unwrap();
        let mut pending = subscription();
        observations.failed();
        assert!(matches!(
            pending.next().await,
            Err(DesktopError::Unavailable)
        ));
        let mut next = subscription();
        observations.set("observer", "no-changes").unwrap();
        observations.set("observer", "changes").unwrap();
        assert!(matches!(next.next().await, Err(DesktopError::Denied)));
    }

    #[test]
    fn takeover_invalidates_existing_permits_and_blocks_regrant() {
        let policy = crate::Policy::default();
        let observations = &policy.observations;
        let (_tx, rx) = watch::channel(());
        let agent = policy.session("agent".into(), rx.clone(), || Some(true));
        let owner = policy.session("owner".into(), rx, || Some(true));
        observations.set("agent", "input").unwrap();
        observations.set("agent", "observe").unwrap();
        observations.set("owner", "supervise").unwrap();
        observations.set("other", "observe").unwrap();
        let original = crate::actions::Permit::new(&agent).unwrap();
        observations.supervise(&owner, "pause", "agent").unwrap();
        assert!(crate::actions::Permit::new(&agent).is_err());
        assert!(observations.permission("agent", "observe").is_ok());
        observations.supervise(&owner, "resume", "agent").unwrap();
        assert!(original.check().is_err());
        let resumed = crate::actions::Permit::new(&agent).unwrap();
        let viewer = observations.viewer(true);
        assert!(resumed.check().is_err());
        assert!(observations.permission("agent", "observe").is_err());
        assert!(observations.permission("other", "observe").is_ok());
        assert!(observations.set("agent", "input").is_err());
        drop(viewer);
        assert!(crate::actions::Permit::new(&agent).is_err());
        observations.set("agent", "input").unwrap();
        assert!(resumed.check().is_err());
        assert!(crate::actions::Permit::new(&agent).is_ok());
    }

    #[test]
    fn history_cannot_cross_approval_boundaries() {
        let observations = ObservationService::default();
        let policy = crate::Policy::default();
        let (_tx, rx) = watch::channel(());
        let alice = policy.session("alice".into(), rx.clone(), || Some(false));
        let bob = policy.session("bob".into(), rx, || Some(true));
        observations.set("alice", "recall").unwrap();
        observations.state
            .lock()
            .unwrap()
            .history
            .push_back(frame(Instant::now()));
        std::thread::sleep(Duration::from_millis(1));
        observations.set("bob", "recall").unwrap();
        assert!(observations.recall(&bob, 0).unwrap().is_none());
        assert!(observations.recall(&alice, 0).unwrap().is_some());
        assert!(observations.recall(&alice, 30_000).unwrap().is_none());
        observations.set("alice", "off").unwrap();
        assert!(observations.state.lock().unwrap().history.is_empty());
        assert!(observations.recall(&alice, 0).is_err());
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
        assert!(!state.active());
        state.viewer = true;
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
