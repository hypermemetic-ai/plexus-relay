//! Resolve and supervise the operator's configured provider for one lease.
use plexus::Channel;
use plexus_transport_webrtc::{
    Video,
    desktop::{Access, serve},
};
use std::time::Duration;
use tokio::{net::UnixStream, time::timeout};

// A provider command is configured by the local node service only. No MLS
// parameter can select an executable, destination, display or extra arguments.
pub(super) enum Source {
    Socket(std::path::PathBuf),
    Command(std::path::PathBuf),
}

impl Source {
    pub(super) fn resolve(
        path: &std::path::Path,
        configured: Option<std::ffi::OsString>,
    ) -> anyhow::Result<Self> {
        use std::os::unix::fs::FileTypeExt;
        // A pinned command must never inherit a leftover local screen socket.
        if std::env::var_os("RELAY_DESKTOP_COMMAND_ONLY").is_some() {
            return Self::command(configured);
        }
        match path.symlink_metadata() {
            Ok(meta) => {
                anyhow::ensure!(meta.file_type().is_socket());
                Ok(Self::Socket(path.to_owned()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::command(configured),
            Err(e) => Err(e.into()),
        }
    }

    fn command(configured: Option<std::ffi::OsString>) -> anyhow::Result<Self> {
        let provider =
            std::path::PathBuf::from(configured.ok_or_else(|| anyhow::anyhow!("no provider"))?);
        anyhow::ensure!(provider.is_absolute() && provider.is_file());
        Ok(Self::Command(provider))
    }

    pub(super) async fn serve(
        self,
        dc: Channel,
        control: bool,
        video: Option<Video>,
    ) -> anyhow::Result<()> {
        let access = if control {
            Access::Control
        } else {
            Access::View
        };
        let provider = match self {
            Self::Socket(path) => {
                return serve(dc, UnixStream::connect(path).await?, access, video).await;
            }
            Self::Command(provider) => provider,
        };
        // Start only after the authenticated data channel is up. Keep the
        // provider scoped to this call, including while portal approval waits.
        let dir = tempfile::Builder::new()
            .prefix("relay-screen-")
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir()?;
        let path = dir.path().join("screen.sock");
        let mut cmd = tokio::process::Command::new(provider);
        cmd.args(["-rfbport", "-1", "-rfbunixpath"])
            .arg(&path)
            .args(["-SecurityTypes", "None", "-AlwaysShared"])
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        cmd.env(
            "RELAY_DESKTOP_LOCAL_CURSOR",
            if control && video.is_some() { "1" } else { "0" },
        );
        cmd.env_remove("RELAY_DESKTOP_VIDEO");
        if video.is_some() {
            cmd.env("RELAY_DESKTOP_VIDEO", "vp8/1");
        }
        if !control {
            cmd.args(["-AcceptKeyEvents=0", "-AcceptPointerEvents=0"]);
        }
        let mut child = cmd.spawn()?;
        let ready = async {
            loop {
                anyhow::ensure!(child.try_wait()?.is_none(), "sharing declined");
                match UnixStream::connect(&path).await {
                    Ok(socket) => return Ok::<_, anyhow::Error>(socket),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                        ) =>
                    {
                        tokio::time::sleep(Duration::from_millis(80)).await
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        };
        let socket = timeout(Duration::from_secs(60), ready).await??;
        serve(dc, socket, access, video).await
    }
}
