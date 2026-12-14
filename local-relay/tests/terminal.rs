use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver},
    time::{Duration, Instant},
};

use plexus::{
    Connection,
    tls::{Dial, Identity},
};
use portable_pty::{CommandBuilder, PtySize, native_pty_system};

const RELAY: &str = env!("CARGO_BIN_EXE_relay");
const LIMIT: Duration = Duration::from_secs(10);

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn daemon(home: &Path) -> (Daemon, PathBuf, String) {
    let dir = home.join(".local/share/simple-relay/d29yaw"); // base64url("work")
    fs::create_dir_all(&dir).unwrap();
    let standin = home.join("standin");
    fs::write(
        &standin,
        br#"#!/bin/sh
/bin/stty -echo -icanon min 1
printf '\033[5n'
answer=$(/bin/dd bs=1 count=4 2>/dev/null)
[ "$answer" = "$(printf '\033[0n')" ] || exit 23
printf 'READY '
/bin/stty size
key=$(/bin/dd bs=1 count=1 2>/dev/null)
printf 'READ[%s]\n' "$key"
key=$(/bin/dd bs=1 count=1 2>/dev/null)
printf 'DONE[%s] ' "$key"
/bin/stty size
"#,
    )
    .unwrap();
    fs::set_permissions(&standin, fs::Permissions::from_mode(0o700)).unwrap();
    let config = serde_json::json!({"programs":{"standin":[standin]}, "folders":[home]});
    fs::write(dir.join("locus.json"), serde_json::to_vec(&config).unwrap()).unwrap();
    fs::write(dir.join("relay.key"), [99u8; 32]).unwrap();
    let upstream = Identity::generate().unwrap();
    let mut daemon = Daemon(
        Command::new(RELAY)
            .args([
                "--destination",
                "work",
                "--server-key",
                upstream.principal(),
                "--user",
                "person",
                "--url",
                "wss://127.0.0.1:1/",
                "--data",
            ])
            .arg(&dir)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let limit = Instant::now() + LIMIT;
    loop {
        if let Ok(port) = fs::read_to_string(dir.join("terminal.port"))
            && port.trim().parse::<u16>().is_ok()
        {
            let url = format!("wss://127.0.0.1:{}/", port.trim());
            return (daemon, dir, url);
        }
        assert!(
            daemon.0.try_wait().unwrap().is_none(),
            "daemon exited on startup"
        );
        assert!(Instant::now() < limit, "no owner listener");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn until(rx: &Receiver<Vec<u8>>, output: &mut Vec<u8>, expected: &[u8]) {
    let deadline = Instant::now() + LIMIT;
    while !output.windows(expected.len()).any(|part| part == expected) {
        output.extend(
            rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|e| {
                    panic!("terminal output {:?}: {e}", String::from_utf8_lossy(output))
                }),
        );
    }
}

#[test]
fn owner_runs_in_a_terminal_and_rejoins_the_same_log_by_offset() {
    let home = tempfile::tempdir().unwrap();
    let (_daemon, dir, _) = daemon(home.path());
    let pair = native_pty_system()
        .openpty(PtySize {
            rows: 30,
            cols: 91,
            ..Default::default()
        })
        .unwrap();
    let saved = pair.master.get_termios().unwrap();
    let mut run = CommandBuilder::new(RELAY);
    run.args(["run", "standin"]);
    run.env("HOME", home.path());
    run.cwd(home.path());
    let mut terminal = pair.slave.spawn_command(run).unwrap();
    drop(pair.slave);
    let mut reader = pair.master.try_clone_reader().unwrap();
    let mut writer = pair.master.take_writer().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = [0; 4096];
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let mut output = Vec::new();
    until(&rx, &mut output, b"READY 30 91");
    assert!(
        !output.windows(4).any(|part| part == b"\x1b[5n"),
        "a real terminal would answer the query a second time"
    );
    assert_ne!(
        pair.master.get_termios().unwrap().local_flags,
        saved.local_flags
    );
    writer.write_all(b"z").unwrap();
    until(&rx, &mut output, b"READ[z]");
    pair.master
        .resize(PtySize {
            rows: 33,
            cols: 88,
            ..Default::default()
        })
        .unwrap();

    // Wait for the size RPC to reach the inner PTY before asking it to print
    // the final size. This uses the same authenticated endpoint as join.
    let id = String::from_utf8_lossy(&output)
        .lines()
        .find_map(|line| {
            line.strip_prefix("session ")
                .map(str::trim)
                .map(str::to_owned)
        })
        .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        use agent_terminal::AgentTerminal;
        use plexus::PeerInterface;
        let key = Identity::from_key_file(dir.join("relay.key")).unwrap();
        let port = fs::read_to_string(dir.join("terminal.port")).unwrap();
        let url = format!("wss://127.0.0.1:{}/", port.trim());
        let (wire, _) = Dial::new(&key, key.principal())
            .unwrap()
            .connect(&url)
            .await
            .unwrap();
        let (connection, drive) = Connection::new(wire, Some(AgentTerminal::HASH));
        tokio::spawn(drive);
        let client = AgentTerminal::client(connection);
        tokio::time::timeout(LIMIT, async {
            loop {
                let session = client.sessions().await.unwrap().pop().unwrap();
                assert_eq!(session.id, id);
                if (session.rows, session.cols) == (33, 88) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    });
    writer.write_all(b"!").unwrap();
    until(&rx, &mut output, b"DONE[!] 33 88");
    let deadline = Instant::now() + LIMIT;
    loop {
        if let Some(status) = terminal.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(
            Instant::now() < deadline,
            "run hung after the stand-in exited"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        pair.master.get_termios().unwrap().local_flags,
        saved.local_flags
    );
    let replay = Command::new(RELAY)
        .args(["join", &id, "--after", "0", "--data"])
        .arg(dir)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        replay.status.success(),
        "{}",
        String::from_utf8_lossy(&replay.stderr)
    );
    assert_eq!(
        replay.stdout,
        b"\x1b[5nREADY 30 91\r\nREAD[z]\r\nDONE[!] 33 88\r\n"
    );
}

#[tokio::test]
async fn loopback_requires_the_machine_key_even_when_the_port_and_pin_are_known() {
    use agent_terminal::AgentTerminal;
    use plexus::PeerInterface;
    let home = tempfile::tempdir().unwrap();
    let (_daemon, dir, url) = daemon(home.path());
    let owner = Identity::from_key_file(dir.join("relay.key")).unwrap();
    let stranger = Identity::generate().unwrap();
    let connect = |me: &Identity| {
        let dial = Dial::new(me, owner.principal()).unwrap();
        let url = url.clone();
        async move {
            let (wire, _) = dial.connect(&url).await?;
            let (conn, drive) = Connection::new(wire, Some(AgentTerminal::HASH));
            tokio::spawn(drive);
            conn.ready().await.map_err(std::io::Error::other)?;
            AgentTerminal::client(conn)
                .sessions()
                .await
                .map_err(std::io::Error::other)
        }
    };
    assert!(
        tokio::time::timeout(LIMIT, connect(&stranger))
            .await
            .unwrap()
            .is_err()
    );
    assert!(
        tokio::time::timeout(LIMIT, connect(&owner))
            .await
            .unwrap()
            .unwrap()
            .is_empty()
    );
}
