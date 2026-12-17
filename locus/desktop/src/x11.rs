//! Native X11 backend for a single approved desktop lease. Only the local
//! process selects DISPLAY and supplies the X authority.
use anyhow::{Context, Result, ensure};
use std::collections::{HashMap, HashSet};
use x11rb::{
    connection::Connection,
    protocol::{xproto::*, xtest::ConnectionExt as _},
    rust_connection::RustConnection,
};

pub(super) struct Desktop {
    conn: RustConnection,
    root: Window,
    pixels: Pixels,
    control: bool,
    keys: HashMap<u32, (u8, bool)>,
    held: HashSet<u8>,
    buttons: u8,
}

struct Pixels {
    bytes: usize,
    pad: usize,
    little: bool,
    masks: [u32; 3],
}

impl Pixels {
    fn from_screen(setup: &Setup, screen: &Screen) -> Result<Self> {
        let visual = screen
            .allowed_depths
            .iter()
            .flat_map(|d| &d.visuals)
            .find(|v| v.visual_id == screen.root_visual)
            .context("missing X11 root visual")?;
        let format = setup
            .pixmap_formats
            .iter()
            .find(|f| f.depth == screen.root_depth)
            .context("missing X11 pixmap format")?;
        let masks = [visual.red_mask, visual.green_mask, visual.blue_mask];
        ensure!(
            visual.class == VisualClass::TRUE_COLOR
                && !masks.contains(&0)
                && matches!(format.bits_per_pixel, 16 | 24 | 32)
                && matches!(format.scanline_pad, 8 | 16 | 32),
            "unsupported X11 pixel format"
        );
        Ok(Self {
            bytes: usize::from(format.bits_per_pixel / 8),
            pad: usize::from(format.scanline_pad / 8),
            little: setup.image_byte_order == ImageOrder::LSB_FIRST,
            masks,
        })
    }

    fn rgba(&self, mut data: Vec<u8>, width: usize, height: usize) -> Result<Vec<u8>> {
        let used = width * self.bytes;
        let stride = used.next_multiple_of(self.pad);
        ensure!(data.len() >= stride * height, "short X11 image");
        // Avoid another full frame allocation for the usual BGRX root.
        if self.bytes == 4 && self.little && self.masks == [0xff0000, 0xff00, 0xff] {
            data.truncate(stride * height);
            for pixel in data.chunks_exact_mut(4) {
                pixel.swap(0, 2);
                pixel[3] = 255;
            }
            return Ok(data);
        }
        let mut out = Vec::with_capacity(width * height * 4);
        for row in data.chunks_exact(stride).take(height) {
            for bytes in row[..used].chunks_exact(self.bytes) {
                let mut word = [0; 4];
                let pixel = if self.little {
                    word[..self.bytes].copy_from_slice(bytes);
                    u32::from_le_bytes(word)
                } else {
                    word[4 - self.bytes..].copy_from_slice(bytes);
                    u32::from_be_bytes(word)
                };
                for mask in self.masks {
                    let shift = mask.trailing_zeros();
                    let max = u64::from(mask >> shift);
                    let value = u64::from((pixel & mask) >> shift);
                    out.push(((value * 255 + max / 2) / max) as u8);
                }
                out.push(255);
            }
        }
        Ok(out)
    }
}

impl Desktop {
    pub(super) fn new(control: bool) -> Result<Self> {
        let (conn, screen) = RustConnection::connect(None)?;
        Self::open(conn, screen, control)
    }

    fn open(conn: RustConnection, screen: usize, control: bool) -> Result<Self> {
        let setup = conn.setup();
        let screen = &setup.roots[screen];
        let root = screen.root;
        let pixels = Pixels::from_screen(setup, screen)?;
        let mut keys = HashMap::new();
        if control {
            conn.xtest_get_version(2, 2)?.reply()?;
            let min = setup.min_keycode;
            let map = conn
                .get_keyboard_mapping(min, setup.max_keycode - min + 1)?
                .reply()?;
            let columns = usize::from(map.keysyms_per_keycode);
            ensure!(columns > 0, "empty X11 keymap");
            // Prefer an unshifted key. Further columns need layout-specific
            // modifiers, so do not silently type another symbol for them.
            for column in 0..columns.min(2) {
                for (code, row) in (min..=setup.max_keycode).zip(map.keysyms.chunks_exact(columns))
                {
                    if row[column] != 0 {
                        keys.entry(row[column]).or_insert((code, column == 1));
                    }
                }
            }
        }
        Ok(Self {
            conn,
            root,
            pixels,
            control,
            keys,
            held: HashSet::new(),
            buttons: 0,
        })
    }

    pub(super) fn has_key(&self, key: u32) -> bool {
        self.keys.contains_key(&key)
    }
    pub(super) fn size(&self) -> Result<(u16, u16)> {
        // The root can resize during a lease.
        let g = self.conn.get_geometry(self.root)?.reply()?;
        ensure!(
            g.width > 0
                && g.height > 0
                && g.width <= 32768
                && g.height <= 32768
                && u32::from(g.width) * u32::from(g.height) <= 64 * 1024 * 1024,
            "unsupported X11 root size"
        );
        Ok((g.width, g.height))
    }

    pub(super) fn capture(&mut self) -> Result<(u32, u32, Vec<u8>)> {
        let (w, h) = self.size()?;
        let frame = self
            .conn
            .get_image(ImageFormat::Z_PIXMAP, self.root, 0, 0, w, h, u32::MAX)?
            .reply()?;
        Ok((
            w.into(),
            h.into(),
            self.pixels.rgba(frame.data, w.into(), h.into())?,
        ))
    }

    fn send(&self, event: u8, detail: u8, x: i16, y: i16) -> Result<()> {
        self.conn
            .xtest_fake_input(event, detail, 0, self.root, x, y, 0)?
            .check()?;
        Ok(())
    }

    fn keycode(&mut self, code: u8, down: bool) -> Result<()> {
        if down {
            self.send(KEY_PRESS_EVENT, code, 0, 0)?;
            self.held.insert(code);
        } else if self.held.contains(&code) {
            self.send(KEY_RELEASE_EVENT, code, 0, 0)?;
            self.held.remove(&code);
        }
        Ok(())
    }

    pub(super) fn key(&mut self, sym: u32, down: bool) -> Result<()> {
        ensure!(self.control, "view-only desktop");
        let Some(&(code, shifted)) = self.keys.get(&sym) else {
            return Ok(());
        };
        // Some RFB clients send the shifted symbol without Shift itself.
        // Preserve a Shift already held by either the owner or the viewer.
        if shifted
            && down
            && !self
                .conn
                .query_pointer(self.root)?
                .reply()?
                .mask
                .contains(KeyButMask::SHIFT)
        {
            let Some(&(shift, _)) = self.keys.get(&0xffe1) else {
                return Ok(());
            };
            self.keycode(shift, true)?;
            let typed = self.keycode(code, true);
            self.keycode(shift, false)?;
            return typed;
        }
        self.keycode(code, down)
    }

    pub(super) fn pointer(&mut self, x: u16, y: u16, mask: u8) -> Result<()> {
        ensure!(self.control, "view-only desktop");
        let (w, h) = self.size()?;
        let scale =
            |n: u16, size: u16| ((u32::from(n) * u32::from(size - 1) + 32767) / 65535) as i16;
        let (x, y) = (scale(x, w), scale(y, h));
        self.send(MOTION_NOTIFY_EVENT, 0, x, y)?;
        // Xvfb's first XI2 motion may still carry the previous position.
        // Confirm the absolute location before sending a button transition.
        if mask != self.buttons {
            self.send(MOTION_NOTIFY_EVENT, 0, x, y)?;
        }
        for i in 0..8 {
            let bit = 1 << i;
            if (mask ^ self.buttons) & bit != 0 {
                let event = if mask & bit != 0 {
                    BUTTON_PRESS_EVENT
                } else {
                    BUTTON_RELEASE_EVENT
                };
                self.send(event, i + 1, 0, 0)?;
                self.buttons ^= bit;
            }
        }
        Ok(())
    }
}

impl Drop for Desktop {
    fn drop(&mut self) {
        for &code in &self.held {
            let _ = self.send(KEY_RELEASE_EVENT, code, 0, 0);
        }
        for i in 0..8 {
            if self.buttons & (1 << i) != 0 {
                let _ = self.send(BUTTON_RELEASE_EVENT, i + 1, 0, 0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader},
        os::unix::net::UnixStream,
        process::{Child, Command, Stdio},
    };
    use x11rb::rust_connection::DefaultStream;

    #[test]
    fn pixel_formats() -> Result<()> {
        let mut layout = Pixels {
            bytes: 4,
            pad: 4,
            little: true,
            masks: [0xff0000, 0xff00, 0xff],
        };
        assert_eq!(layout.rgba(vec![3, 2, 1, 0], 1, 1)?, [1, 2, 3, 255]);
        layout.bytes = 3;
        layout.little = false;
        assert_eq!(
            layout.rgba(vec![1, 2, 3, 0, 4, 5, 6, 0], 1, 2)?,
            [1, 2, 3, 255, 4, 5, 6, 255]
        );
        assert!(layout.rgba(vec![0; 7], 1, 2).is_err());
        layout.bytes = 2;
        layout.masks = [0xf800, 0x7e0, 0x1f];
        assert_eq!(
            layout.rgba(vec![0xf8, 0, 7, 0xe0], 2, 1)?,
            [255, 0, 0, 255, 0, 255, 0, 255]
        );
        Ok(())
    }

    struct Server(Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    #[ignore = "requires the Xvfb executable in PLEXUS_TEST_XVFB"]
    fn private_x11() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let auth = dir.path().join("auth");
        let mut cookie = [0; 16];
        getrandom::fill(&mut cookie).map_err(|_| anyhow::anyhow!("test cookie"))?;
        let protocol = b"MIT-MAGIC-COOKIE-1";
        // FamilyWild, empty host and display fields. The server chooses a
        // free socket. Neither this test nor the child uses the real DISPLAY.
        std::fs::write(
            &auth,
            [&b"\xff\xff\0\0\0\0\0\x12"[..], protocol, b"\0\x10", &cookie].concat(),
        )?;
        let mut server = Server(
            Command::new(std::env::var("PLEXUS_TEST_XVFB")?)
                .env_remove("DISPLAY")
                .env_remove("XAUTHORITY")
                .args([
                    "-displayfd",
                    "1",
                    "-nolisten",
                    "tcp",
                    "-noreset",
                    "-screen",
                    "0",
                    "160x120x24",
                    "-auth",
                ])
                .arg(auth)
                .stdout(Stdio::piped())
                .spawn()?,
        );
        let mut line = String::new();
        BufReader::new(server.0.stdout.take().unwrap()).read_line(&mut line)?;
        let number: u16 = line.trim().parse()?;
        let connect = || -> Result<RustConnection> {
            let stream = UnixStream::connect(format!("/tmp/.X11-unix/X{number}"))?;
            let (stream, _) = DefaultStream::from_unix_stream(stream)?;
            Ok(RustConnection::connect_to_stream_with_auth_info(
                stream,
                0,
                protocol.to_vec(),
                cookie.to_vec(),
            )?)
        };
        let mut view = Desktop::open(connect()?, 0, false)?;
        let conn = connect()?;
        let root = view.root;
        conn.change_window_attributes(
            root,
            &ChangeWindowAttributesAux::new().background_pixel(0x336699),
        )?
        .check()?;
        conn.clear_area(false, root, 0, 0, 0, 0)?.check()?;
        let (w, h, pixels) = view.capture()?;
        assert_eq!((w, h, pixels.len()), (160, 120, 160 * 120 * 4));
        assert_eq!(&pixels[..4], &[0x33, 0x66, 0x99, 255]);
        assert!(view.pointer(0, 0, 1).is_err());
        assert!(view.key(0xffe1, true).is_err());
        let state = || -> Result<QueryPointerReply> { Ok(conn.query_pointer(root)?.reply()?) };
        {
            let mut desktop = Desktop::open(connect()?, 0, true)?;
            desktop.key(u32::MAX, true)?;
            desktop.key('A' as u32, true)?;
            desktop.key('A' as u32, false)?;
            assert!(!state()?.mask.contains(KeyButMask::SHIFT));
            desktop.key(0xffe1, true)?;
            desktop.pointer(65535, 65535, 1)?;
            let p = state()?;
            assert_eq!((p.root_x, p.root_y), (159, 119));
            assert!(p.mask.contains(KeyButMask::SHIFT | KeyButMask::BUTTON1));
        }
        assert!(
            !state()?
                .mask
                .intersects(KeyButMask::SHIFT | KeyButMask::BUTTON1)
        );
        Ok(())
    }
}
