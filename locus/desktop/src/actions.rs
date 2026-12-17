//! Input is a separate, short-lived grant. Never pass an untrusted device a raw input handle.
use super::{Context, desktop::DesktopError as Error};
use tokio::sync::watch;

pub(super) struct Permit {
    ctx: Context,
    generation: watch::Receiver<()>,
}
impl Permit {
    pub fn new(ctx: &Context) -> Result<Self, Error> {
        if (ctx.writable)() != Some(true) || ctx.closed.has_changed().unwrap_or(true) {
            return Err(Error::Denied);
        }
        let generation = ctx.policy.observations.permission(&ctx.principal, "input")?;
        Ok(Self {
            ctx: ctx.clone(),
            generation,
        })
    }
    pub fn check(&self) -> Result<(), Error> {
        if (self.ctx.writable)() != Some(true)
            || self.ctx.closed.has_changed().unwrap_or(true)
            || self.generation.has_changed().unwrap_or(true)
        {
            return Err(Error::Denied);
        }
        self.ctx
            .policy
            .observations
            .permission(&self.ctx.principal, "input")?;
        Ok(())
    }
}

fn symbol(s: &str) -> Result<u32, Error> {
    if s.len() == 1 && s.as_bytes()[0].is_ascii_graphic() {
        return Ok(s.as_bytes()[0] as u32);
    }
    Ok(match s.to_ascii_lowercase().as_str() {
        "ctrl" | "control" => 0xffe3,
        "alt" => 0xffe9,
        "shift" => 0xffe1,
        "super" | "meta" => 0xffeb,
        "enter" | "return" => 0xff0d,
        "tab" => 0xff09,
        "escape" | "esc" => 0xff1b,
        "backspace" => 0xff08,
        "delete" => 0xffff,
        "space" | " " => 32,
        "left" => 0xff51,
        "up" => 0xff52,
        "right" => 0xff53,
        "down" => 0xff54,
        "home" => 0xff50,
        "end" => 0xff57,
        "pageup" => 0xff55,
        "pagedown" => 0xff56,
        name if name.starts_with('f') => {
            0xffbd
                + name[1..]
                    .parse::<u32>()
                    .ok()
                    .filter(|i| (1..=12).contains(i))
                    .ok_or(Error::InvalidInput)?
        }
        _ => return Err(Error::InvalidInput),
    })
}
pub(super) enum Action {
    Point(u32, u32, u8, i32),
    Text(String),
    Keys(String),
}
pub(super) fn native(ctx: &Context) -> Result<(), Error> {
    let provider = super::Source::resolve(
        &ctx.policy.socket,
        std::env::var_os("RELAY_DESKTOP_PROVIDER"),
    )
    .map_err(|_| Error::Unavailable)?;
    if !provider.requires_video() {
        return Err(Error::Unavailable);
    }
    #[cfg(target_os = "linux")]
    if std::env::var_os("WAYLAND_DISPLAY").is_some() {
        return Err(Error::Unavailable);
    }
    Ok(())
}

pub(super) async fn run(ctx: &Context, action: Action) -> Result<(), Error> {
    let permit = Permit::new(ctx)?;
    native(ctx)?;
    let lock = ctx
        .policy
        .input
        .clone()
        .try_lock_owned()
        .map_err(|_| Error::Busy)?;
    tokio::task::spawn_blocking(move || {
        let _lock = lock;
        permit.check()?;
        #[cfg(target_os = "linux")]
        let mut device = crate::x11::Desktop::new(true).map_err(|_| Error::Unavailable)?;
        #[cfg(not(target_os = "linux"))]
        let mut device = crate::platform::Desktop::new(true).map_err(|_| Error::Unavailable)?;
        let unavailable = |_| Error::Unavailable;
        match action {
            Action::Point(x, y, mask, steps) => {
                if steps.unsigned_abs() > 32 {
                    return Err(Error::InvalidInput);
                }
                #[cfg(target_os = "linux")]
                let (w, h) = device.size().map_err(unavailable)?;
                #[cfg(not(target_os = "linux"))]
                let (w, h, _) = device.capture().map_err(unavailable)?;
                let norm = |n: u32, side: u32| {
                    if n < side {
                        Ok((n * 65535 / side.saturating_sub(1).max(1)) as u16)
                    } else {
                        Err(Error::InvalidInput)
                    }
                };
                let (x, y) = (norm(x, w.into())?, norm(y, h.into())?);
                let mask = if steps > 0 {
                    16
                } else if steps < 0 {
                    8
                } else {
                    mask
                };
                for _ in 0..steps.unsigned_abs().max(1) {
                    permit.check()?;
                    device.pointer(x, y, mask).map_err(unavailable)?;
                    if mask != 0 {
                        device.pointer(x, y, 0).map_err(unavailable)?;
                    }
                }
            }
            Action::Text(ref text) | Action::Keys(ref text) => {
                if text.is_empty() || text.len() > 2048 {
                    return Err(Error::InvalidInput);
                }
                let chord = matches!(action, Action::Keys(_));
                let codes: Vec<u32> = if chord {
                    let keys = text
                        .split(',')
                        .map(|s| symbol(s.trim()))
                        .collect::<Result<Vec<_>, _>>()?;
                    if keys.len() > 6 {
                        return Err(Error::InvalidInput);
                    }
                    keys
                } else {
                    text.chars()
                        .map(|c| match c {
                            '\n' => Ok(0xff0d),
                            '\t' => Ok(0xff09),
                            ' '..='~' => Ok(c as u32),
                            _ => Err(Error::InvalidInput),
                        })
                        .collect::<Result<_, _>>()?
                };
                #[cfg(target_os = "linux")]
                if codes.iter().any(|k| !device.has_key(*k)) {
                    return Err(Error::InvalidInput);
                }
                for &code in &codes {
                    permit.check()?;
                    device.key(code, true).map_err(unavailable)?;
                    if !chord {
                        device.key(code, false).map_err(unavailable)?;
                    }
                }
                if chord {
                    for &code in codes.iter().rev() {
                        device.key(code, false).map_err(unavailable)?;
                    }
                }
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| Error::Unavailable)?
}
