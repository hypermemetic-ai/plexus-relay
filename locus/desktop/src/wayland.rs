//! One fresh, non-persistent portal session per desktop lease. The only
//! PipeWire source is the descriptor and stream granted by the compositor.
use anyhow::{Context, Result, bail, ensure};
use ashpd::{
    desktop::{
        Session,
        remote_desktop::{Axis, DeviceType, KeyState, RemoteDesktop, SelectDevicesOptions},
        screencast::{CursorMode, Screencast, SelectSourcesOptions, SourceType, Stream},
    },
    zbus::Connection,
};
use futures::StreamExt;
use std::{
    os::fd::{AsRawFd, OwnedFd},
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};

pub(super) struct Desktop {
    // Dropping the sender cancels the actor, including pending portal requests.
    _stop: oneshot::Sender<()>,
    input: mpsc::Sender<Event>,
    control: bool,
    pipeline: gst::Pipeline,
    _remote: OwnedFd,
}

enum Event {
    Key(u32, bool),
    Pointer(u16, u16, u8),
}

struct Source {
    remote: OwnedFd,
    node: u32,
    serial: Option<u64>,
}

impl Source {
    fn open(&self, api: &'static gst::Api) -> Result<gst::Pipeline> {
        let target = match self.serial {
            Some(id) => format!("target-object={id}"),
            None => format!("path={}", self.node),
        };
        let fd = self.remote.as_raw_fd();
        api.launch(&format!("pipewiresrc fd={fd} {target} keepalive-time=125"))
    }
    fn from_grant(remote: OwnedFd, streams: &[Stream]) -> Result<Self> {
        let [stream] = streams else {
            bail!("expected one portal screen")
        };
        let node = stream.pipe_wire_node_id();
        ensure!(node != u32::MAX, "invalid PipeWire node");
        Ok(Self {
            remote,
            node,
            serial: stream.pipewire_serial(),
        })
    }
}

impl Desktop {
    // Called by physical.rs on a blocking worker while the Tokio runtime
    // services D-Bus. Never wait for consent on the transport's event loop.
    pub(super) fn new(control: bool, stopped: impl Fn() -> bool) -> Result<Self> {
        ensure!(!stopped(), "desktop lease ended");
        let api = gst::load()?;
        let (stop, mut end) = oneshot::channel();
        let (input, events) = mpsc::channel(64);
        let (ready, grant) = oneshot::channel();
        let runtime = tokio::runtime::Handle::try_current()?;
        let task = runtime.spawn(async move {
            // Never close a shared bus connection. Closing this dedicated
            // sender also dismisses a request with no session handle yet.
            let bus = tokio::select! {
                biased;
                _ = &mut end => return Ok(()),
                bus = Connection::session() => bus?,
            };
            let result = portal(bus.clone(), control, ready, events, end).await;
            let _ = bus.close().await;
            result
        });
        let source = runtime.block_on(async {
            let approval = async {
                match grant.await {
                    Ok(source) => Ok(source),
                    Err(_) => {
                        task.await??;
                        bail!("portal closed")
                    }
                }
            };
            wait_for_approval(approval, stopped).await
        })?;
        let pipeline = source.open(api)?;
        Ok(Self {
            _stop: stop,
            input,
            control,
            pipeline,
            _remote: source.remote,
        })
    }

    pub(super) fn capture(&mut self) -> Result<(u32, u32, Vec<u8>)> {
        ensure!(!self.input.is_closed(), "screen sharing ended");
        let frame = self.pipeline.frame()?;
        ensure!(!self.input.is_closed(), "screen sharing ended");
        Ok(frame)
    }

    fn send(&self, event: Event) -> Result<()> {
        ensure!(self.control, "view-only desktop");
        self.input
            .try_send(event)
            .map_err(|_| anyhow::anyhow!("portal input unavailable"))
    }
    pub(super) fn key(&mut self, sym: u32, down: bool) -> Result<()> {
        self.send(Event::Key(sym, down))
    }
    pub(super) fn pointer(&mut self, x: u16, y: u16, mask: u8) -> Result<()> {
        self.send(Event::Pointer(x, y, mask))
    }
}

async fn wait_for_approval<T>(
    approval: impl Future<Output = Result<T>>,
    stopped: impl Fn() -> bool,
) -> Result<T> {
    let cancel = async {
        while !stopped() {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    };
    tokio::select! {
        biased;
        _ = cancel => bail!("desktop lease ended"),
        result = tokio::time::timeout(Duration::from_secs(60),approval) => {
            ensure!(!stopped(), "desktop lease ended");
            result.context("portal approval timed out")?
        }
    }
}

async fn portal(
    bus: Connection,
    control: bool,
    ready: oneshot::Sender<Source>,
    mut events: mpsc::Receiver<Event>,
    mut stop: oneshot::Receiver<()>,
) -> Result<()> {
    // Cancel consent immediately. Once a lease exists, let it release input
    // before closing the private portal connection.
    let (active, mut started) = oneshot::channel();
    let lease = session_loop(bus, control, ready, &mut events, active);
    tokio::pin!(lease);
    tokio::select! {
        biased;
        result = &mut lease => return result,
        _ = &mut started => {},
        _ = &mut stop => return Ok(()),
    }
    lease.await
}

async fn session_loop(
    bus: Connection,
    control: bool,
    ready: oneshot::Sender<Source>,
    events: &mut mpsc::Receiver<Event>,
    active: oneshot::Sender<()>,
) -> Result<()> {
    let cast = Screencast::with_connection(bus.clone()).await?;
    let options = SelectSourcesOptions::default()
        .set_sources(SourceType::MONITOR)
        .set_cursor_mode(if control {
            CursorMode::HIDDEN
        } else {
            CursorMode::EMBEDDED
        })
        .set_multiple(false);
    if !control {
        // ScreenCast alone cannot inject input. Never request RemoteDesktop
        // permission for a view-only lease.
        let session = cast.create_session(Default::default()).await?;
        let closed = session.receive_closed().await?;
        futures::pin_mut!(closed);
        cast.select_sources(&session, options).await?.response()?;
        let result = cast
            .start(&session, None, Default::default())
            .await?
            .response()?;
        let fd = cast
            .open_pipe_wire_remote(&session, Default::default())
            .await?;
        let _ = ready.send(Source::from_grant(fd, result.streams())?);
        closed.next().await;
        return Ok(());
    }
    let remote = RemoteDesktop::with_connection(bus).await?;
    let session = remote.create_session(Default::default()).await?;
    let closed = session.receive_closed().await?;
    futures::pin_mut!(closed);
    let required = DeviceType::KEYBOARD | DeviceType::POINTER;
    remote
        .select_devices(
            &session,
            SelectDevicesOptions::default().set_devices(required),
        )
        .await?
        .response()?;
    cast.select_sources(&session, options).await?.response()?;
    let result = remote
        .start(&session, None, Default::default())
        .await?
        .response()?;
    ensure!(
        result.devices().contains(required),
        "keyboard or pointer permission denied"
    );
    let fd = cast
        .open_pipe_wire_remote(&session, Default::default())
        .await?;
    let source = Source::from_grant(fd, result.streams())?;
    let (w, h) = result.streams()[0]
        .size()
        .context("missing logical monitor size")?;
    ensure!(w > 0 && h > 0, "invalid monitor dimensions");
    let mut device = Input {
        remote: &remote,
        session: &session,
        node: source.node,
        w,
        h,
        buttons: 0,
        held: Default::default(),
    };
    let _ = active.send(());
    if ready.send(source).is_err() {
        return Ok(());
    }
    let result = async {
        loop {
            tokio::select! {
                biased;
                _ = closed.next() => break,
                event = events.recv() => match event {
                    Some(_) if events.is_closed() => break,
                    Some(event) => tokio::time::timeout(Duration::from_secs(1),device.notify(event)).await??,
                    None => break,
                }
            }
        }
        Ok(())
    }.await;
    let _ = tokio::time::timeout(Duration::from_secs(1), device.release()).await;
    result
}

struct Input<'a> {
    remote: &'a RemoteDesktop,
    session: &'a Session<RemoteDesktop>,
    node: u32,
    w: i32,
    h: i32,
    buttons: u8,
    held: std::collections::BTreeSet<i32>,
}
fn state(down: bool) -> KeyState {
    if down {
        KeyState::Pressed
    } else {
        KeyState::Released
    }
}
// Portal coordinates are logical, not the potentially scaled video pixels.
fn coordinate(value: u16, extent: i32) -> f64 {
    f64::from(value) * f64::from(extent - 1) / 65535.0
}
impl Input<'_> {
    async fn release(&mut self) {
        for &sym in &self.held {
            let _ = self
                .remote
                .notify_keyboard_keysym(self.session, sym, state(false), Default::default())
                .await;
        }
        for (i, code) in [272, 274, 273].into_iter().enumerate() {
            if self.buttons & (1 << i) != 0 {
                let _ = self
                    .remote
                    .notify_pointer_button(self.session, code, state(false), Default::default())
                    .await;
            }
        }
    }
    async fn notify(&mut self, event: Event) -> Result<()> {
        let (x, y, mask) = match event {
            Event::Key(sym, down) => {
                if let Ok(sym) = i32::try_from(sym) {
                    if down {
                        ensure!(
                            self.held.len() < 256 || self.held.contains(&sym),
                            "too many held keys"
                        );
                        self.held.insert(sym);
                    }
                    self.remote
                        .notify_keyboard_keysym(self.session, sym, state(down), Default::default())
                        .await?;
                    if !down {
                        self.held.remove(&sym);
                    }
                }
                return Ok(());
            }
            Event::Pointer(x, y, mask) => (x, y, mask),
        };
        self.remote
            .notify_pointer_motion_absolute(
                self.session,
                self.node,
                coordinate(x, self.w),
                coordinate(y, self.h),
                Default::default(),
            )
            .await?;
        for (i, code) in [272, 274, 273].into_iter().enumerate() {
            let bit = 1 << i;
            if (mask ^ self.buttons) & bit != 0 {
                self.buttons |= mask & bit;
                self.remote
                    .notify_pointer_button(
                        self.session,
                        code,
                        state(mask & bit != 0),
                        Default::default(),
                    )
                    .await?;
            }
        }
        for (i, axis) in [
            Axis::Vertical,
            Axis::Vertical,
            Axis::Horizontal,
            Axis::Horizontal,
        ]
        .into_iter()
        .enumerate()
        {
            if mask & !self.buttons & (8 << i) != 0 {
                self.remote
                    .notify_pointer_axis_discrete(
                        self.session,
                        axis,
                        if i % 2 == 0 { -1 } else { 1 },
                        Default::default(),
                    )
                    .await?;
            }
        }
        self.buttons = mask;
        Ok(())
    }
}

// GStreamer 1.x C ABI. Keep all opaque pointers on this worker. No GObject
// layout assumptions, subprocesses, PATH lookups or build-time C headers.
mod gst {
    use anyhow::{Context, Result, ensure};
    use libloading::Library;
    use std::{
        ffi::{CString, c_char, c_int, c_void},
        ptr::null_mut,
        sync::OnceLock,
    };

    type Ptr = *mut c_void;
    type Int = c_int;
    type Str = *const c_char;

    macro_rules! api {
        ($($name:ident($($arg:ty),*) -> $ret:ty;)+) => {
            pub(super) struct Api {
                $($name:unsafe extern "C" fn($($arg),*) -> $ret,)+
                _lib:Library,
            }
            impl Api {
                fn init()->Result<Self>{
                    // libgstapp links libgstreamer. Look up the stable C
                    // entry points in this handle and its dependencies.
                    unsafe {
                        let lib = Library::new("libgstapp-1.0.so.0")?;
                        let api=Self{
                            $($name:*lib.get(concat!(stringify!($name),"\0").as_bytes())?,)+
                            _lib:lib,
                        };
                        ensure!((api.gst_init_check)(null_mut(),null_mut(),null_mut())!=0,"GStreamer initialization failed");
                        Ok(api)
                    }
                }
            }
        }
    }
    api! {
        gst_init_check(*mut Int,*mut *mut *mut c_char,*mut Ptr) -> Int;
        gst_parse_launch_full(Str,Ptr,Int,*mut Ptr) -> Ptr;
        gst_bin_get_by_name(Ptr,Str) -> Ptr;
        gst_object_unref(Ptr) -> ();
        gst_element_set_state(Ptr,Int) -> Int;
        gst_app_sink_try_pull_sample(Ptr,u64) -> Ptr;
        gst_app_sink_is_eos(Ptr) -> Int;
        gst_element_get_bus(Ptr) -> Ptr;
        gst_bus_pop_filtered(Ptr,Int) -> Ptr;
        gst_message_unref(Ptr) -> ();
        gst_sample_get_caps(Ptr) -> Ptr;
        gst_sample_get_buffer(Ptr) -> Ptr;
        gst_sample_unref(Ptr) -> ();
        gst_caps_get_structure(Ptr,u32) -> Ptr;
        gst_structure_get_int(Ptr,Str,*mut Int) -> Int;
        gst_buffer_get_size(Ptr) -> usize;
        gst_buffer_extract(Ptr,usize,Ptr,usize) -> usize;
    }

    pub(super) fn load() -> Result<&'static Api> {
        // GStreamer registers process-wide types. Never unload the library
        // while those types or its streaming threads may still exist.
        static API: OnceLock<Result<Api>> = OnceLock::new();
        API.get_or_init(Api::init)
            .as_ref()
            .map_err(|e| anyhow::anyhow!("{e}"))
            .context("GStreamer appsink unavailable")
    }

    pub(super) struct Pipeline {
        api: &'static Api,
        pipeline: Ptr,
        sink: Ptr,
        bus: Ptr,
        last: Ptr,
    }

    impl Api {
        pub(super) fn launch(&'static self, source: &str) -> Result<Pipeline> {
            // Only numeric FD and node identifiers vary in the production
            // graph. Fail on any parse error; never start a partial graph.
            let spec = CString::new(format!(
                "{source} ! videoconvert ! video/x-raw,format=RGBA ! appsink name=frames sync=false max-buffers=1 drop=true wait-on-eos=false"
            ))?;
            const FATAL_ERRORS: Int = 1;
            const PLAYING: Int = 4;
            unsafe {
                let pipeline = (self.gst_parse_launch_full)(
                    spec.as_ptr(),
                    null_mut(),
                    FATAL_ERRORS,
                    null_mut(),
                );
                ensure!(
                    !pipeline.is_null(),
                    "PipeWire or GStreamer video plugins unavailable"
                );
                let sink = (self.gst_bin_get_by_name)(pipeline, c"frames".as_ptr());
                let stream = Pipeline {
                    api: self,
                    pipeline,
                    sink,
                    bus: (self.gst_element_get_bus)(pipeline),
                    last: null_mut(),
                };
                ensure!(
                    !sink.is_null() && !stream.bus.is_null(),
                    "missing GStreamer appsink or bus"
                );
                ensure!(
                    (self.gst_element_set_state)(pipeline, PLAYING) != 0,
                    "cannot start PipeWire stream"
                );
                Ok(stream)
            }
        }
    }

    impl Pipeline {
        pub(super) fn frame(&mut self) -> Result<(u32, u32, Vec<u8>)> {
            // Some compositors only produce new frames on damage. Hold one
            // sample (buffer + caps) for this lease. After the first frame,
            // never wait on the sink in the input-processing thread.
            unsafe {
                let wait = if self.last.is_null() {
                    1_000_000_000
                } else {
                    0
                };
                let sample = (self.api.gst_app_sink_try_pull_sample)(self.sink, wait);
                if !sample.is_null() {
                    self.clear_sample();
                    self.last = sample;
                }
                const ERROR: Int = 1 << 1;
                let error = (self.api.gst_bus_pop_filtered)(self.bus, ERROR);
                if !error.is_null() {
                    (self.api.gst_message_unref)(error);
                    anyhow::bail!("PipeWire pipeline failed");
                }
                if sample.is_null() {
                    ensure!(
                        (self.api.gst_app_sink_is_eos)(self.sink) == 0,
                        "PipeWire stream ended"
                    );
                    ensure!(!self.last.is_null(), "no initial PipeWire frame");
                }
                self.copy(self.last)
            }
        }

        fn clear_sample(&mut self) {
            if !self.last.is_null() {
                unsafe {
                    (self.api.gst_sample_unref)(self.last);
                }
                self.last = null_mut();
            }
        }

        fn copy(&self, sample: Ptr) -> Result<(u32, u32, Vec<u8>)> {
            let api = self.api;
            unsafe {
                let buffer = (api.gst_sample_get_buffer)(sample);
                let caps = (api.gst_sample_get_caps)(sample);
                ensure!(!buffer.is_null() && !caps.is_null(), "empty video sample");
                let format = (api.gst_caps_get_structure)(caps, 0);
                let (mut w, mut h) = (0, 0);
                ensure!(
                    !format.is_null()
                        && (api.gst_structure_get_int)(format, c"width".as_ptr(), &mut w) != 0
                        && (api.gst_structure_get_int)(format, c"height".as_ptr(), &mut h) != 0
                        && (2..=32768).contains(&w)
                        && (2..=32768).contains(&h)
                        && w * h <= 64 * 1024 * 1024,
                    "unsupported portal frame size"
                );
                let len = (w * h * 4) as usize;
                ensure!(
                    (api.gst_buffer_get_size)(buffer) == len,
                    "expected packed RGBA video"
                );
                let mut bytes = vec![0u8; len];
                ensure!(
                    (api.gst_buffer_extract)(buffer, 0, bytes.as_mut_ptr().cast(), len) == len,
                    "short portal frame"
                );
                Ok((w as u32, h as u32, bytes))
            }
        }
    }

    impl Drop for Pipeline {
        fn drop(&mut self) {
            const NULL: Int = 1;
            unsafe {
                self.clear_sample();
                (self.api.gst_element_set_state)(self.pipeline, NULL);
                if !self.bus.is_null() {
                    (self.api.gst_object_unref)(self.bus);
                }
                if !self.sink.is_null() {
                    (self.api.gst_object_unref)(self.sink);
                }
                (self.api.gst_object_unref)(self.pipeline);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Only the test harness starts programs. Run this one test in a child
    // with a clean environment so no command can touch a login session.
    #[test]
    #[ignore = "needs PipeWire tools, gst-launch-1.0, videotestsrc, jq and bash"]
    fn private_pipewire() -> Result<()> {
        if std::env::var_os("PLEXUS_TEST_PIPEWIRE_NODE").is_none() {
            let dir = tempfile::tempdir_in("/tmp")?;
            let status = std::process::Command::new("bash").env_clear()
                .env("PATH","/usr/bin:/bin")
                .env("HOME",dir.path())
                .env("PIPEWIRE_RUNTIME_DIR",dir.path())
                .env("XDG_RUNTIME_DIR",dir.path())
                .env("PLEXUS_TEST_PIPEWIRE_DIR",dir.path())
                .arg("-c").arg(r#"
set -eu
pipewire >"$HOME/daemon.log" 2>&1 &
pids=($!)
trap 'kill "${pids[@]}" 2>/dev/null || :; wait || :' EXIT
for i in {1..60}; do [[ -S $HOME/pipewire-0 ]] && break; sleep .05; done
gst-launch-1.0 -q videotestsrc is-live=true pattern=red ! video/x-raw,format=BGRx,width=160,height=120,framerate=30/1 ! pipewiresink mode=provide stream-properties=props,node.name=rust-proof,media.class=Video/Source &
pids+=($!)
for i in {1..60}; do
    id=$(pw-dump | jq -r '.[] | select(.type=="PipeWire:Interface:Node" and .info.props["node.name"]=="rust-proof") | .id')
    [[ -n $id ]] && break
    sleep .05
done
[[ $id =~ ^[0-9]+$ ]]
(
    for i in {1..140}; do
        if [[ -n $(pw-link -i) ]]; then
            pw-link "$(pw-link -o | head -1)" "$(pw-link -i | head -1)" && break
        fi
        sleep .01
    done
) &
pids+=($!)
PLEXUS_TEST_PIPEWIRE_NODE="$id" timeout 8 "$1" --exact wayland::tests::private_pipewire --ignored
"#).arg("private-pipewire").arg(std::env::current_exe()?).status()?;
            ensure!(status.success(), "PipeWire test failed");
            return Ok(());
        }
        let dir = std::env::var("PLEXUS_TEST_PIPEWIRE_DIR")?;
        ensure!(
            dir == std::env::var("HOME")?
                && dir == std::env::var("PIPEWIRE_RUNTIME_DIR")?
                && dir == std::env::var("XDG_RUNTIME_DIR")?
                && dir.starts_with("/tmp/"),
            "expected private PipeWire fixture"
        );
        let socket =
            std::os::unix::net::UnixStream::connect(std::path::Path::new(&dir).join("pipewire-0"))?;
        let source = Source {
            remote: socket.into(),
            node: std::env::var("PLEXUS_TEST_PIPEWIRE_NODE")?.parse()?,
            serial: None,
        };
        let mut pipeline = source.open(gst::load()?)?;
        let (w, h, rgba) = pipeline.frame()?;
        assert_eq!((w, h, rgba.len()), (160, 120, 160 * 120 * 4));
        assert!(rgba[0] >= 250 && rgba[1] <= 4 && rgba[2] <= 4 && rgba[3] == 255);
        Ok(())
    }

    #[test]
    fn logical_coordinates() {
        assert_eq!(coordinate(0, 1920), 0.0);
        assert_eq!(coordinate(u16::MAX, 1920), 1919.0);
        assert_eq!(coordinate(u16::MAX, 1), 0.0);
    }
    #[tokio::test]
    async fn approval_cancel_and_deny() {
        let start = std::time::Instant::now();
        let canceled = wait_for_approval::<()>(std::future::pending(), || {
            start.elapsed() >= Duration::from_millis(2)
        });
        let error = tokio::time::timeout(Duration::from_secs(1), canceled)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.to_string(), "desktop lease ended");
        let denied = wait_for_approval::<()>(async { bail!("denied") }, || false).await;
        assert_eq!(denied.unwrap_err().to_string(), "denied");
    }
    #[test]
    #[ignore = "requires GStreamer 1.x appsink and test plugins"]
    fn stationary_display() -> Result<()> {
        let mut stream=gst::load()?.launch("videotestsrc is-live=true pattern=red ! video/x-raw,width=160,height=120,framerate=1/4")?;
        let first = stream.frame()?;
        std::thread::sleep(Duration::from_millis(1150));
        let start = std::time::Instant::now();
        assert_eq!(stream.frame()?, first);
        assert!(
            start.elapsed() < Duration::from_millis(150),
            "input worker waited for screen damage"
        );
        Ok(())
    }
    #[test]
    #[ignore = "requires GStreamer 1.x appsink and test plugins"]
    fn synthetic_frames() -> Result<()> {
        let api = gst::load()?;
        let mut pipeline = api
            .launch("videotestsrc num-buffers=1 pattern=red ! video/x-raw,width=160,height=120")?;
        let (w, h, rgba) = pipeline.frame()?;
        assert_eq!((w, h, rgba.len()), (160, 120, 160 * 120 * 4));
        assert!(rgba[0] >= 250 && rgba[1] <= 4 && rgba[2] <= 4 && rgba[3] == 255);
        std::thread::sleep(Duration::from_millis(40));
        assert!(pipeline.frame().is_err());
        Ok(())
    }
}

#[cfg(test)]
mod portal_fixture {
    use super::*;
    use ashpd::zbus::{
        MessageStream,
        connection::Builder,
        wire::{ObjectPath, OwnedVariant, Variant},
    };
    use std::{
        collections::HashMap,
        io::{BufRead, BufReader},
        process::{Child, Command, Stdio},
    };
    type Options = HashMap<String, OwnedVariant>;

    struct Bus(Child);
    impl Drop for Bus {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[tokio::test]
    #[ignore = "requires dbus-daemon"]
    async fn private_portal() -> Result<()> {
        // Use only the address of a private daemon we have started here.
        // Its portal name is owned by the fixture before a client connects.
        let mut daemon = Bus(Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address=1"])
            .stdout(Stdio::piped())
            .spawn()?);
        let mut address = String::new();
        BufReader::new(daemon.0.stdout.take().unwrap()).read_line(&mut address)?;
        let address = address.trim();
        ensure!(address.starts_with("unix:"));
        let server = Builder::address(address).build().await?;
        server
            .request_name("org.freedesktop.portal.Desktop")
            .await?;
        for (control, deny) in [(true, true), (false, false), (true, false)] {
            let client = Builder::address(address).build().await?;
            let (ready, grant) = oneshot::channel();
            let (input, events) = mpsc::channel(8);
            let mut messages = MessageStream::from(&server);
            let (stop, end) = oneshot::channel();
            let task = tokio::spawn(portal(client, control, ready, events, end));
            let (held, pressed) = oneshot::channel();
            let serve = async {
                let mut asked = false;
                let mut session = String::new();
                let mut sent = false;
                let mut held = Some(held);
                while let Some(message) = messages.next().await {
                    let message = message?;
                    if message.message_type() != ashpd::zbus::message::Type::MethodCall {
                        continue;
                    }
                    let header = message.header();
                    let method = header.member().unwrap().as_str();
                    let body = message.body();
                    let opts: Options = match method {
                        "GetAll" => {
                            server
                                .reply(&header, &HashMap::from([("version", Variant::from(3u32))]))
                                .await?;
                            continue;
                        }
                        "Get" => {
                            server.reply(&header, &Variant::from(3u32)).await?;
                            continue;
                        }
                        "CreateSession" => body.deserialize()?,
                        "SelectDevices" | "SelectSources" => {
                            body.deserialize::<(ObjectPath, Options)>()?.1
                        }
                        "Start" => body.deserialize::<(ObjectPath, String, Options)>()?.2,
                        "OpenPipeWireRemote" => {
                            ensure!(!deny);
                            let (a, _) = std::os::unix::net::UnixStream::pair()?;
                            let fd = ashpd::wire::OwnedFd::from(OwnedFd::from(a));
                            server.reply(&header, &fd).await?;
                            if !control {
                                break;
                            }
                            continue;
                        }
                        "NotifyPointerMotionAbsolute" => {
                            let (_, _, node, x, y) =
                                body.deserialize::<(ObjectPath, Options, u32, f64, f64)>()?;
                            assert_eq!((node, x, y), (42, 799.0, 0.0));
                            server.reply(&header, &()).await?;
                            continue;
                        }
                        "NotifyKeyboardKeysym" => {
                            let (_, _, key, state) =
                                body.deserialize::<(ObjectPath, Options, i32, u32)>()?;
                            assert_eq!(key, 107);
                            server.reply(&header, &()).await?;
                            if let Some(held) = held.take() {
                                assert_eq!(state, 1);
                                held.send(()).unwrap();
                                continue;
                            }
                            assert_eq!(state, 0);
                            sent = true;
                            break;
                        }
                        _ => bail!("unexpected portal method {method}"),
                    };
                    let sender = header.sender().unwrap();
                    let id = sender.as_str()[1..].replace('.', "_");
                    let token = opts["handle_token"].downcast_ref::<&str>()?;
                    let request = format!("/org/freedesktop/portal/desktop/request/{id}/{token}");
                    server
                        .reply(&header, &ObjectPath::try_from(request.as_str())?)
                        .await?;
                    let mut props = HashMap::new();
                    if method == "CreateSession" {
                        let handle = opts["session_handle_token"].downcast_ref::<&str>()?;
                        session = format!("/org/freedesktop/portal/desktop/session/{id}/{handle}");
                        props.insert("session_handle", Variant::from(session.as_str()));
                    }
                    if method == "SelectDevices" {
                        assert!(control);
                        asked = true;
                    }
                    if method == "Start" {
                        assert_eq!(asked, control);
                        if control {
                            props.insert("devices", Variant::from(3u32));
                        }
                        props.insert(
                            "streams",
                            Variant::from(vec![(
                                42u32,
                                HashMap::from([("size", Variant::from((800i32, 600i32)))]),
                            )]),
                        );
                    }
                    let denied = deny && method == "Start";
                    server
                        .emit_signal(
                            Some(sender),
                            request.as_str(),
                            "org.freedesktop.portal.Request",
                            "Response",
                            &(u32::from(denied), props),
                        )
                        .await?;
                    if denied {
                        break;
                    }
                }
                assert_eq!(sent, control && !deny);
                Ok::<_, anyhow::Error>(session)
            };
            let mut stop = Some(stop);
            let mut input = Some(input);
            let check = async {
                if deny {
                    assert!(grant.await.is_err())
                } else {
                    let stream = grant.await?;
                    assert_eq!(stream.node, 42);
                    if control {
                        input
                            .as_ref()
                            .unwrap()
                            .try_send(Event::Pointer(65535, 0, 0))
                            .unwrap();
                        input
                            .as_ref()
                            .unwrap()
                            .try_send(Event::Key(107, true))
                            .unwrap();
                        pressed.await?;
                        drop(input.take());
                        drop(stop.take());
                    }
                }
                Ok::<_, anyhow::Error>(())
            };
            let (session, _) = tokio::time::timeout(Duration::from_secs(3), async {
                tokio::try_join!(serve, check)
            })
            .await??;
            if !deny {
                server
                    .emit_signal(
                        None::<&str>,
                        session.as_str(),
                        "org.freedesktop.portal.Session",
                        "Closed",
                        &Options::new(),
                    )
                    .await?;
            }
            let result = tokio::time::timeout(Duration::from_secs(1), task).await??;
            assert_eq!(result.is_err(), deny, "{result:?}");
        }
        Ok(())
    }
}
