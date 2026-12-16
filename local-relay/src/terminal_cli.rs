//! The machine's own terminal joins over mutually pinned loopback TLS.
#[cfg(unix)]
use futures::StreamExt;
use plexus::{
    Connection, Server,
    tls::{Dial, Identity, Listen},
};
#[cfg(unix)]
use rustix::termios::{OptionalActions, Termios, tcgetattr, tcgetwinsize, tcsetattr};
#[cfg(unix)]
use std::io::{IsTerminal, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    fs::{File, OpenOptions, TryLockError},
    io,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::time::timeout;
#[cfg(unix)]
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::mpsc,
};

const PORT: &str = "terminal.port";
#[cfg(unix)]
const LOCK: &str = PORT;
#[cfg(windows)]
const LOCK: &str = "locus.lock";

/// Hold the file lock for the daemon's lifetime. A second daemon for the
/// same destination must never open a different set of terminals.
pub async fn listen(dir: &Path, me: &Identity, server: Arc<Server>) -> io::Result<File> {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    options.mode(0o600);
    let file = options
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join(LOCK))?;
    file.try_lock().map_err(|e| match e {
        TryLockError::WouldBlock => io::Error::other("a local relay already owns this directory"),
        TryLockError::Error(e) => e,
    })?;
    let addr = Listen::new(me, [me.principal()])?
        .spawn(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), server)
        .await?;
    // Windows locks prevent other processes from reading the locked bytes.
    // Keep the port discovery file separate from the lifetime lock there.
    #[cfg(windows)]
    std::fs::write(dir.join(PORT), format!("{}\n", addr.port()))?;
    #[cfg(unix)]
    {
        file.set_len(0)?;
        writeln!(&file, "{}", addr.port())?;
    }
    Ok(file)
}

/// Without an explicit destination the shorthand selects the sole running
/// daemon in the normal data directory. Stale port files are unlocked.
pub fn running(root: &Path) -> io::Result<Option<PathBuf>> {
    let mut found = None;
    for entry in root.read_dir()? {
        let entry = entry?;
        if entry.file_type()?.is_dir()
            && active(&entry.path())?
            && found.replace(entry.path()).is_some()
        {
            return Err(io::Error::other(
                "choose a computer with --destination or --data",
            ));
        }
    }
    Ok(found)
}

pub fn active(dir: &Path) -> io::Result<bool> {
    match File::open(dir.join(LOCK)) {
        Ok(file) => match file.try_lock_shared() {
            Err(TryLockError::WouldBlock) => Ok(true),
            Err(TryLockError::Error(e)) => Err(e),
            Ok(()) => Ok(false),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub async fn connect(dir: &Path, me: &Identity) -> io::Result<Connection> {
    let port: u16 = std::fs::read_to_string(dir.join(PORT))?
        .trim()
        .parse()
        .map_err(io::Error::other)?;
    let url = format!("wss://127.0.0.1:{port}/");
    timeout(Duration::from_secs(10), async {
        let (wire, _) = Dial::new(me, me.principal())?.connect(&url).await?;
        let (conn, driver) = Connection::new(wire, Some(plexus_locus::OWNER_HELLO));
        tokio::spawn(driver);
        conn.ready().await.map_err(io::Error::other)?;
        Ok(conn)
    })
    .await?
}

#[cfg(unix)]
pub use interactive::{bind, join, start};
#[cfg(unix)]
mod interactive {
    use super::*;
    use plexus::PeerInterface;
    use plexus_dispatch::{Dispatch, dispatch::Frame};

    type Client = <Dispatch as PeerInterface>::Client;

    pub async fn bind(conn: Connection) -> io::Result<Client> {
        // The owner hello predates Dispatch. Only run and join need its interface.
        let hash = timeout(
            Duration::from_secs(10),
            conn.call(
                &format!("{}._hash", Dispatch::NAMESPACE),
                serde_json::json!({}),
            ),
        )
        .await?;
        let incompatible = || {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "Incompatible Dispatch interface. Update and restart the running Locus daemon.",
            )
        };
        match hash {
            Ok(raw) if serde_json::from_str::<&str>(raw.get())? == Dispatch::HASH => {
                Ok(Dispatch::client(conn))
            }
            Ok(_) => Err(incompatible()),
            Err(e) if e.code() == Some("not-found") => Err(incompatible()),
            Err(e) => Err(io::Error::other(e)),
        }
    }

    fn window_size() -> Option<(u16, u16)> {
        let window = tcgetwinsize(io::stdin()).ok()?;
        (window.ws_col != 0 && window.ws_row != 0)
            .then_some((window.ws_col.clamp(10, 1000), window.ws_row.clamp(2, 500)))
    }

    pub async fn start(client: &Client, kind: &str, cwd: &Path) -> io::Result<String> {
        let (cols, rows) = window_size().unzip();
        let cwd = std::path::absolute(cwd)?;
        let cwd = cwd
            .to_str()
            .ok_or_else(|| io::Error::other("cwd is not UTF-8"))?;
        let session = client
            .start(kind.to_owned(), cwd.to_owned(), None, cols, rows)
            .await
            .map_err(io::Error::other)?;
        eprintln!("session {}", session.id);
        Ok(session.id)
    }

    struct RawTerminal(Termios);

    impl RawTerminal {
        fn enter() -> io::Result<Option<Self>> {
            if !io::stdin().is_terminal() {
                return Ok(None);
            }
            let original = tcgetattr(io::stdin())?;
            let mut raw = original.clone();
            raw.make_raw();
            tcsetattr(io::stdin(), OptionalActions::Now, &raw)?;
            Ok(Some(Self(original)))
        }
    }

    impl Drop for RawTerminal {
        fn drop(&mut self) {
            let _ = tcsetattr(io::stdin(), OptionalActions::Now, &self.0);
        }
    }

    async fn type_keys(client: &Client, id: &str) -> io::Result<()> {
        // A blocking stdin read on a Tokio worker can hold up runtime shutdown
        // indefinitely after the PTY exits. This CLI thread dies with the process.
        let (send, mut keys) = mpsc::channel(1);
        std::thread::spawn(move || {
            let mut input = io::stdin().lock();
            let mut buf = [0; 4096];
            loop {
                let chunk = match input.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => Ok(buf[..n].to_vec()),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => Err(e),
                };
                if send.blocking_send(chunk).is_err() {
                    break;
                }
            }
        });
        while let Some(chunk) = keys.recv().await {
            client
                .write(id.to_owned(), chunk?)
                .await
                .map_err(io::Error::other)?;
        }
        // A closed input pipe can still be following the program's output.
        futures::future::pending().await
    }

    pub async fn join(client: &Client, id: &str, after: Option<u64>) -> io::Result<()> {
        let mut frames = client
            .watch(id.to_owned(), after)
            .map_err(io::Error::other)?;
        let mut resized = signal(SignalKind::window_change())?;
        let mut terminated = signal(SignalKind::terminate())?;
        let mut hung_up = signal(SignalKind::hangup())?;
        let mut interrupted = signal(SignalKind::interrupt())?;
        let mut display = io::stdout()
            .is_terminal()
            .then(plexus_dispatch::terminal::DisplayFilter::default);
        let _raw = RawTerminal::enter()?;
        let typing = type_keys(client, id);
        tokio::pin!(typing);
        loop {
            tokio::select! {
                frame = frames.next() => {
                    let frame = frame.ok_or_else(|| io::Error::other("lost terminal watch"))?.map_err(io::Error::other)?;
                    let bytes = match frame {
                        Frame::Screen(snapshot) => snapshot.ansi,
                        Frame::Output(bytes) => bytes,
                        Frame::Resized { .. } => continue,
                        Frame::Ended { .. } => return Ok(()),
                        Frame::Failed(message) => return Err(io::Error::other(message)),
                        Frame::Missing(id) => return Err(io::Error::other(format!("no session {id}"))),
                    };
                    let mut output = io::stdout().lock();
                    if let Some(filter) = &mut display {
                        output.write_all(&filter.render(&bytes))?;
                    } else {
                        output.write_all(&bytes)?;
                    }
                    output.flush()?;
                }
                result = &mut typing => return result,
                _ = resized.recv() => {
                    if let Some((cols, rows)) = window_size() {
                        client.resize(id.to_owned(), cols, rows).await.map_err(io::Error::other)?;
                    }
                }
                _ = terminated.recv() => return Ok(()),
                _ = hung_up.recv() => return Ok(()),
                _ = interrupted.recv() => return Ok(()),
            }
        }
    }
}
