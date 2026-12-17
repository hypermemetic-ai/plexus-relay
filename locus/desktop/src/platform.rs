//! A single lease on the primary display, confined to the capture worker.
use anyhow::{Context, Result, ensure};
use enigo::{Axis, Button, Coordinate, Direction, Enigo, Key, Keyboard, Mouse, Settings};
use xcap::Monitor;

#[cfg(target_os = "macos")]
fn permission(control: bool) -> Result<()> {
    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGPreflightScreenCaptureAccess() -> bool;
    }
    #[link(name = "ApplicationServices", kind = "framework")]
    unsafe extern "C" {
        fn AXIsProcessTrusted() -> bool;
    }
    // SAFETY: Both are parameterless process permission queries. Never
    // trigger a system prompt on behalf of a remote peer.
    ensure!(
        unsafe { CGPreflightScreenCaptureAccess() },
        "Screen Recording permission required"
    );
    ensure!(
        !control || unsafe { AXIsProcessTrusted() },
        "Accessibility permission required"
    );
    Ok(())
}

#[cfg(windows)]
fn permission(_: bool) -> Result<()> {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentThreadId() -> u32;
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetThreadDesktop(thread: u32) -> *mut c_void;
        fn GetUserObjectInformationW(
            object: *mut c_void,
            index: i32,
            buffer: *mut c_void,
            len: u32,
            needed: *mut u32,
        ) -> i32;
    }
    const UOI_IO: i32 = 6;
    // Never attach to another desktop. The worker must already be on the
    // interactive desktop. SendInput and capture errors also end the lease.
    let mut active = 0i32;
    // SAFETY: the current thread owns this borrowed desktop handle. UOI_IO
    // writes one BOOL to the provided buffer. The size output is optional.
    let ok = unsafe {
        let desktop = GetThreadDesktop(GetCurrentThreadId());
        !desktop.is_null()
            && GetUserObjectInformationW(
                desktop,
                UOI_IO,
                (&raw mut active).cast(),
                size_of::<i32>() as u32,
                std::ptr::null_mut(),
            ) != 0
    };
    ensure!(ok && active != 0, "interactive desktop unavailable");
    Ok(())
}

pub(super) struct Desktop {
    monitor: Monitor,
    input: Option<Enigo>,
    held: Vec<Key>,
    buttons: u8,
}

const BUTTONS: [(u8, Button); 3] = [(1, Button::Left), (2, Button::Middle), (4, Button::Right)];
const WHEEL: [(u8, Axis, i32); 4] = [
    (8, Axis::Vertical, -1),
    (16, Axis::Vertical, 1),
    (32, Axis::Horizontal, -1),
    (64, Axis::Horizontal, 1),
];

impl Desktop {
    pub(super) fn new(control: bool) -> Result<Self> {
        permission(control)?;
        let mut primary = None;
        for screen in Monitor::all()? {
            if screen.is_primary()? {
                primary = Some(screen);
                break;
            }
        }
        let monitor = primary.context("primary display unavailable")?;
        let input = if control {
            Some(Enigo::new(&Settings {
                open_prompt_to_get_permissions: false,
                // Drop releases only the keys and buttons held by this lease.
                release_keys_when_dropped: false,
                ..Default::default()
            })?)
        } else {
            None
        };
        Ok(Self {
            monitor,
            input,
            held: Vec::new(),
            buttons: 0,
        })
    }

    fn check(&self, input: bool) -> Result<()> {
        ensure!(!input || self.input.is_some(), "view-only desktop");
        permission(self.input.is_some())?;
        ensure!(self.monitor.is_primary()?, "primary display changed");
        Ok(())
    }

    pub(super) fn capture(&mut self) -> Result<(u32, u32, Vec<u8>)> {
        self.check(false)?;
        let image = self.monitor.capture_image()?;
        let (width, height) = image.dimensions();
        ensure!(width != 0 && height != 0, "empty display");
        Ok((width, height, image.into_raw()))
    }

    pub(super) fn key(&mut self, sym: u32, down: bool) -> Result<()> {
        self.check(true)?;
        let input = self.input.as_mut().context("view-only desktop")?;
        let key = keysym(sym).context("unsupported keysym")?;
        // Unmapped Unicode keys become keycode zero on macOS or a complete
        // text event on each edge on Windows. Emit text once for these.
        if let Key::Unicode(c) = key {
            if !c.is_ascii() {
                if down {
                    input.text(&c.to_string())?;
                }
                return Ok(());
            }
        }
        #[cfg(target_os = "macos")]
        let key = physical_key(key)?;
        match (down, self.held.iter().position(|&k| k == key)) {
            (true, None) => {
                ensure!(self.held.len() < 64, "too many held keys");
                input.key(key, Direction::Press)?;
                self.held.push(key);
            }
            (false, Some(index)) => {
                input.key(key, Direction::Release)?;
                self.held.remove(index);
            }
            _ => {}
        }
        Ok(())
    }

    pub(super) fn pointer(&mut self, x: u16, y: u16, mask: u8) -> Result<()> {
        self.check(true)?;
        ensure!(mask & 128 == 0, "unsupported button");
        let input = self.input.as_mut().context("view-only desktop")?;
        // Quartz events use display points, even for Retina captures.
        #[cfg(target_os = "macos")]
        let (w, h) = (
            self.monitor.width()?.try_into()?,
            self.monitor.height()?.try_into()?,
        );
        // Enigo normalizes absolute coordinates against GetSystemMetrics.
        #[cfg(windows)]
        let (w, h) = input.main_display()?;
        ensure!(w > 1 && h > 1, "invalid display bounds");
        input.move_mouse(pixel(x, w), pixel(y, h), Coordinate::Abs)?;
        for (bit, button) in BUTTONS {
            if (mask ^ self.buttons) & bit != 0 {
                input.button(
                    button,
                    if mask & bit != 0 {
                        Direction::Press
                    } else {
                        Direction::Release
                    },
                )?;
                self.buttons ^= bit;
            }
        }
        for (bit, axis, distance) in WHEEL {
            if mask & !self.buttons & bit != 0 {
                input.scroll(distance, axis)?;
            }
        }
        self.buttons = mask;
        Ok(())
    }
}

impl Drop for Desktop {
    fn drop(&mut self) {
        if let Some(input) = self.input.as_mut() {
            for (bit, button) in BUTTONS {
                if self.buttons & bit != 0 {
                    let _ = input.button(button, Direction::Release);
                }
            }
            for key in self.held.drain(..).rev() {
                let _ = input.key(key, Direction::Release);
            }
        }
    }
}

// Enigo's Unicode key lookup calls Carbon TIS on the capture worker,
// which traps off the main thread. Use physical ANSI positions for ASCII
// key edges, including releases on Drop. Shift arrives as a separate key.
// The OS applies its active layout to these positions.
#[cfg(target_os = "macos")]
fn physical_key(key: Key) -> Result<Key> {
    let Key::Unicode(c) = key else { return Ok(key) };
    // Indexed by Quartz virtual keycode. Spaces mark non-printable slots.
    const SHIFTED: &str = r#"                  !@#$^%+(&_*)}  {     " :|<?  >  ~"#;
    const KEYS: &str = r#"asdfhgzxcv bqweryt123465=97-80]ou[ip lj'k;\,/nm.  `"#;
    let index = KEYS
        .find(c)
        .or_else(|| SHIFTED.find(c))
        .filter(|_| c != ' ')
        .context("unsupported physical key")?;
    Ok(Key::Other(index as u32))
}

#[cfg(all(test, target_os = "macos"))]
#[test]
fn printable_ascii_avoids_layout_queries() {
    for sym in 0x21..=0x7e {
        assert!(
            matches!(physical_key(keysym(sym).unwrap()), Ok(Key::Other(_))),
            "{sym}"
        );
    }
    for (c, code) in [
        ('k', 0x28),
        ('!', 0x12),
        ('y', 0x10),
        ('~', 0x32),
        ('?', 0x2c),
    ] {
        assert_eq!(physical_key(Key::Unicode(c)).unwrap(), Key::Other(code));
    }
}

fn pixel(value: u16, extent: i32) -> i32 {
    ((i64::from(value) * i64::from(extent - 1) + 32767) / 65535) as i32
}

fn keysym(sym: u32) -> Option<Key> {
    use Key::*;
    Some(match sym {
        0xff08 => Backspace,
        0xff09 | 0xfe20 | 0xff89 => Tab,
        0xff0d | 0xff8d => Return,
        0xff1b => Escape,
        0xff50 | 0xff95 => Home,
        0xff51 | 0xff96 => LeftArrow,
        0xff52 | 0xff97 => UpArrow,
        0xff53 | 0xff98 => RightArrow,
        0xff54 | 0xff99 => DownArrow,
        0xff55 | 0xff9a => PageUp,
        0xff56 | 0xff9b => PageDown,
        0xff57 | 0xff9c => End,
        #[cfg(windows)]
        0xff63 | 0xff9e => Insert,
        0xffff | 0xff9f => Delete,
        0xffbe..=0xffc9 => {
            [F1, F2, F3, F4, F5, F6, F7, F8, F9, F10, F11, F12][(sym - 0xffbe) as usize]
        }
        0xffe1 => LShift,
        0xffe2 => RShift,
        0xffe3 => LControl,
        0xffe4 => RControl,
        0xffe5 => CapsLock,
        0xffe7 | 0xffeb => Meta,
        0xffe9 => Alt,
        #[cfg(windows)]
        0xffe8 | 0xffec => RWin,
        #[cfg(windows)]
        0xffea => RMenu,
        #[cfg(target_os = "macos")]
        0xffe8 | 0xffec => RCommand,
        #[cfg(target_os = "macos")]
        0xffea => ROption,
        0x20 | 0xff80 => Space,
        0xffaa..=0xffab | 0xffad..=0xffb9 => Unicode(char::from_u32(sym - 0xff80)?),
        0x21..=0x7e | 0xa0..=0xff | 0x0100_0100..=0x0110_ffff => {
            Unicode(char::from_u32(sym & 0x00ff_ffff)?.to_ascii_lowercase())
        }
        _ => return std::option::Option::None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalized_edges_stay_inside_display() {
        assert_eq!(pixel(0, 1920), 0);
        assert_eq!(pixel(32768, 1920), 960);
        assert_eq!(pixel(65535, 7680), 7679);
    }

    #[test]
    fn named_and_character_keys_are_distinct() {
        assert_eq!(keysym(0xff51), Some(Key::LeftArrow));
        assert_eq!(keysym(0xffb9), Some(Key::Unicode('9')));
        assert_eq!(keysym(0x0101_f60a), Some(Key::Unicode('😊')));
        assert_eq!(keysym(0x41), keysym(0x61));
        assert_eq!(keysym(0x0100_d800), None);
        assert_eq!(keysym(0), None);
    }
}
