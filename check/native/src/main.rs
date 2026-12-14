// Provider snapshots from simple-relay c4bddec. Run only on fresh hosted CI desktops.
#[cfg(target_os = "linux")]
#[path = "x11.rs"]
mod platform;
#[cfg(not(target_os = "linux"))]
mod platform;
use anyhow::{Result, ensure};
use minifb::{Key, MouseButton, Window, WindowOptions};
use platform::Desktop;
const SIDE: usize = 240;
fn paint(win: &mut Window, color: u32, n: usize) -> Result<()> {
    let buffer = vec![color; SIDE * SIDE];
    for _ in 0..n {
        win.update_with_buffer(&buffer, SIDE, SIDE)?;
    }
    Ok(())
}
fn target(d: &mut Desktop) -> Result<(u16, u16)> {
    let (w, h, rgba) = d.capture()?;
    let (mut x, mut y, mut n) = (0u64, 0u64, 0u64);
    for (i, p) in rgba.chunks_exact(4).enumerate() {
        if p[0] > 215 && p[1] < 56 && p[2] > 204 {
            x += i as u64 % w as u64;
            y += i as u64 / w as u64;
            n += 1;
        }
    }
    println!("Display {w}x{h}, test pixels {n}");
    ensure!(n >= 10000, "test window missing");
    Ok((
        (x * 65535 / n / (w - 1) as u64) as u16,
        (y * 65535 / n / (h - 1) as u64) as u16,
    ))
}
fn main() -> Result<()> {
    ensure!(
        std::env::var("RUNNER_ENVIRONMENT").as_deref() == Ok("github-hosted")
            || cfg!(target_os = "linux") && std::env::var_os("ISOLATED_XVFB").is_some()
    );
    let mut win = Window::new("Plexus desktop test", SIDE, SIDE, WindowOptions::default())?;
    win.set_target_fps(60);
    win.set_position(130, 130);
    let marker = 0xf421ef;
    paint(&mut win, marker, 65)?;
    let mut view = Desktop::new(false)?;
    let (x, y) = target(&mut view)?;
    ensure!(view.pointer(x, y, 1).is_err());
    ensure!(view.key(0x6b, true).is_err());
    drop(view);
    println!("Capture and view-only checks passed");
    let mut input = Desktop::new(true)?;
    input.pointer(x, y, 0)?;
    paint(&mut win, marker, 10)?;
    let (mx, my) = win
        .get_mouse_pos(minifb::MouseMode::Discard)
        .ok_or_else(|| anyhow::anyhow!("pointer outside test window"))?;
    println!("Pointer reached window at {mx},{my}");
    input.pointer(x, y, 1)?;
    paint(&mut win, marker, 10)?;
    ensure!(win.get_mouse_down(MouseButton::Left), "click missing");
    input.pointer(x, y, 0)?;
    paint(&mut win, marker, 10)?;
    ensure!(!win.get_mouse_down(MouseButton::Left), "release missing");
    // minifb 0.28 inverts the Cocoa active flag. Verify focus by observing K below.
    input.key(0x6b, true)?;
    paint(&mut win, marker, 10)?;
    ensure!(win.is_key_down(Key::K), "K keydown missing");
    drop(input);
    paint(&mut win, 0x00ba32, 20)?;
    ensure!(!win.is_key_down(Key::K), "lease left key down");
    let (w, h, frame) = Desktop::new(false)?.capture()?;
    let i = 4
        * ((y as usize * (h - 1) as usize / 65535) * w as usize
            + x as usize * (w - 1) as usize / 65535);
    ensure!(frame[i + 1] > 140 && frame[i] < 60, "repaint missing");
    println!("Pointer, click, keyboard, lease cleanup and repaint passed");
    Ok(())
}
