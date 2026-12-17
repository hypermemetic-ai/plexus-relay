// Compile the actual pinned sibling sources. Run on disposable desktops only.
#[cfg(target_os = "linux")]
#[path = "../../../../plexus-desktop/src/x11.rs"]
mod platform;
#[cfg(not(target_os = "linux"))]
#[path = "../../../../plexus-desktop/src/platform.rs"]
mod platform;
use anyhow::{Result, ensure};
use minifb::{Key, MouseButton, Window, WindowOptions};
use platform::Desktop;
#[path = "../../../../plexus-locus/src/install.rs"]
mod install;
// Stand-in only for the node.json unit test. No MLS, server, or enrollment.
fn local_identity(dir: &std::path::Path, _: Option<()>, _: bool) -> Result<()> {
    std::fs::write(dir.join("relay.key"), [0u8; 32])?;
    Ok(())
}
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
    if std::env::args().nth(1).as_deref() == Some("install") {
        return install::run(false);
    }
    let mut win = Window::new("Plexus desktop test", SIDE, SIDE, WindowOptions::default())?;
    win.set_target_fps(60);
    win.set_position(130, 130);
    let marker = 0xf421ef;
    paint(&mut win, marker, 65)?;
    // Locus owns capture and injection on one blocking worker. The test
    // window belongs on the main thread and acknowledges each event.
    let (requests, receive) = std::sync::mpsc::channel();
    let (respond, responses) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        exercise(|step| {
            requests.send(step)?;
            responses.recv()?
        })
    });
    for step in receive {
        let result = observe(&mut win, marker, step);
        respond
            .send(result)
            .map_err(|_| anyhow::anyhow!("worker stopped"))?;
    }
    worker.join().expect("provider worker panicked")
}

enum Step {
    Move,
    Press,
    Release,
    KeyDown,
    Close,
}
fn observe(win: &mut Window, marker: u32, step: Step) -> Result<()> {
    let closing = matches!(step, Step::Close);
    paint(
        win,
        if closing { 0x00ba32 } else { marker },
        if closing { 20 } else { 10 },
    )?;
    match step {
        Step::Move => {
            let (mx, my) = win
                .get_mouse_pos(minifb::MouseMode::Discard)
                .ok_or_else(|| anyhow::anyhow!("pointer outside test window"))?;
            println!("Pointer reached window at {mx},{my}");
        }
        Step::Press => ensure!(win.get_mouse_down(MouseButton::Left), "click missing"),
        Step::Release => ensure!(!win.get_mouse_down(MouseButton::Left), "release missing"),
        Step::KeyDown => ensure!(win.is_key_down(Key::K), "K keydown missing"),
        Step::Close => ensure!(!win.is_key_down(Key::K), "lease left key down"),
    }
    Ok(())
}

fn exercise(observe: impl Fn(Step) -> Result<()>) -> Result<()> {
    let mut view = Desktop::new(false)?;
    let (x, y) = target(&mut view)?;
    ensure!(view.pointer(x, y, 1).is_err());
    ensure!(view.key(0x6b, true).is_err());
    drop(view);
    println!("Capture and view-only checks passed");
    let mut input = Desktop::new(true)?;
    input.pointer(x, y, 0)?;
    observe(Step::Move)?;
    input.pointer(x, y, 1)?;
    observe(Step::Press)?;
    input.pointer(x, y, 0)?;
    observe(Step::Release)?;
    input.key(0x6b, true)?;
    observe(Step::KeyDown)?;
    drop(input);
    observe(Step::Close)?;
    let (w, h, frame) = Desktop::new(false)?.capture()?;
    let i = 4
        * ((y as usize * (h - 1) as usize / 65535) * w as usize
            + x as usize * (w - 1) as usize / 65535);
    ensure!(frame[i + 1] > 140 && frame[i] < 60, "repaint missing");
    println!("Pointer, click, keyboard, lease cleanup and repaint passed");
    Ok(())
}
