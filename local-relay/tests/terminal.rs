use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver},
    time::{Duration, Instant},
};

use futures::StreamExt;
use plexus::{
    Connection, PeerInterface,
    tls::{Dial, Identity},
};
use plexus_dispatch::Dispatch;
use plexus_locus::{Locus, computer};
use plexus_permissions::computer::Permit;
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use serde_json::{Value, json};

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
        let key = Identity::from_key_file(dir.join("relay.key")).unwrap();
        let port = fs::read_to_string(dir.join("terminal.port")).unwrap();
        let url = format!("wss://127.0.0.1:{}/", port.trim());
        let (wire, _) = Dial::new(&key, key.principal())
            .unwrap()
            .connect(&url)
            .await
            .unwrap();
        let (connection, drive) = Connection::new(wire, Some(Dispatch::HASH));
        tokio::spawn(drive);
        let client = Dispatch::client(connection);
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
    let home = tempfile::tempdir().unwrap();
    let (_daemon, dir, url) = daemon(home.path());
    let owner = Identity::from_key_file(dir.join("relay.key")).unwrap();
    let stranger = Identity::generate().unwrap();
    let connect = |me: &Identity| {
        let dial = Dial::new(me, owner.principal()).unwrap();
        let url = url.clone();
        async move {
            let (wire, _) = dial.connect(&url).await?;
            let (conn, drive) = Connection::new(wire, Some(Dispatch::HASH));
            tokio::spawn(drive);
            conn.ready().await.map_err(std::io::Error::other)?;
            Dispatch::client(conn)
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

async fn read(conn: &Connection, method: &str) -> Value {
    let raw = conn.call(method, json!({})).await.unwrap();
    serde_json::from_str(raw.get()).unwrap()
}

async fn assert_dispatch_only(server: std::sync::Arc<plexus::Server>, hello: &str) -> Connection {
    let (wire, local) = plexus::pair();
    tokio::spawn(server.serve(local));
    let (conn, drive) = Connection::new(wire, Some(hello));
    tokio::spawn(drive);
    conn.ready().await.unwrap();

    let tree = read(&conn, "_tree").await;
    let roots = tree.as_array().unwrap();
    assert_eq!(roots.iter().filter(|p| p["place"] == "dispatch").count(), 1);
    assert!(!roots.iter().any(|p| p["place"] == "locus"));
    assert_eq!(read(&conn, "dispatch._hash").await, Dispatch::HASH);
    let ir = read(&conn, "dispatch._ir").await;
    assert_eq!(ir["activation"], "dispatch");
    assert_eq!(ir["hash"], Dispatch::HASH);
    for method in [
        "locus._hash",
        "locus._ir",
        "locus._stores",
        "locus.sessions",
        "locus.start",
    ] {
        let error = conn.call(method, json!({})).await.unwrap_err();
        assert_eq!(error.code(), Some("not-found"), "{method}: {error}");
    }
    conn
}

async fn private_channel(
    host: &Locus,
    dir: &Path,
    permit: Permit,
    workload: &str,
) -> (Connection, tokio::sync::watch::Sender<()>) {
    let (client, wire) = plexus::pair();
    let wire = wire.with_private_mls(&permit.browser, &permit.host, &permit.group, workload, "s");
    let caller = plexus::Caller::new(permit.browser.clone());
    let (lifetime, closed) = tokio::sync::watch::channel(());
    let server = computer::server(
        permit,
        workload.into(),
        "s".into(),
        plexus::PeerLease::until(std::future::pending()),
        computer::Services {
            terminal: host.shared_terminal(),
            profiles: Default::default(),
            desktop: plexus_desktop::Policy::new(dir),
        },
        closed,
        None,
    );
    tokio::spawn(server.serve_as(wire, caller));
    let (conn, drive) = Connection::new(client, Some(plexus_locus::echo::HASH));
    tokio::spawn(drive);
    conn.ready().await.unwrap();
    (conn, lifetime)
}

#[tokio::test]
async fn dispatch_is_the_only_terminal_and_readers_share_the_owner_session() {
    let dir = tempfile::tempdir().unwrap();
    let config = json!({"programs":{"check":["/bin/true"]},"folders":[dir.path()]});
    fs::write(dir.path().join("locus.json"), config.to_string()).unwrap();
    let owner = Identity::generate().unwrap();
    let relay = Identity::generate().unwrap();
    let host = Locus::open(dir.path(), &owner, relay.principal(), "person", "work").unwrap();

    let owner = assert_dispatch_only(host.owner_server(), Dispatch::HASH).await;
    let paired = assert_dispatch_only(
        plexus_locus::paired_server(host.shared_terminal()),
        plexus_locus::echo::HASH,
    )
    .await;
    let cwd = dir.path().display().to_string();
    let session = Dispatch::client(owner)
        .start("check".into(), cwd, None, None, None, None)
        .await
        .unwrap();
    assert_eq!(
        read(&paired, "dispatch.sessions").await[0]["id"],
        session.id
    );

    // Exercise the real method gate with the route metadata of each private channel.
    for workload in ["paired", "terminal.read"] {
        let permit = Permit {
            harness_history: false,
            computer_peers: Default::default(),
            provider_peers: Default::default(),
            group: "studio".into(),
            user: "person".into(),
            browser: "key:reader".into(),
            host: "machine".into(),
            generation: "current".into(),
            revision: 0,
            operations: ["terminal.read".to_owned()].into(),
        };
        let (reader, _lifetime) = private_channel(&host, dir.path(), permit, workload).await;
        assert_eq!(
            read(&reader, "computer.access").await,
            json!({"canWrite":false})
        );
        assert_eq!(read(&reader, "dispatch._hash").await, Dispatch::HASH);
        assert_eq!(
            read(&reader, "dispatch.sessions").await[0]["id"],
            session.id
        );
        let mut frames = reader
            .stream("dispatch.watch", json!({"id":session.id}))
            .unwrap();
        let frame = tokio::time::timeout(LIMIT, frames.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(serde_json::from_str::<Value>(frame.get()).unwrap()["screen"].is_object());
        drop(frames);
        for (method, args) in [
            ("dispatch.catalog", json!({"kind":"check","cwd":dir.path()})),
            ("dispatch.start", json!({"kind":"check","cwd":dir.path()})),
            ("dispatch.send", json!({"id":session.id,"action":{"prompt":"hello"}})),
            ("dispatch.answer", json!({"id":session.id,"started":session.started,"request":"req","decision":"approve"})),
            ("dispatch.write", json!({"id":session.id,"keys":"eA=="})),
            ("locus.sessions", json!({})),
            ("locus._hash", json!({})),
            ("locus._ir", json!({})),
        ] {
            let error = reader.call(method, args).await.unwrap_err();
            assert_eq!(error.code(), Some("forbidden"), "{method}: {error}");
        }
    }
}

#[tokio::test]
async fn cli_requires_dispatch_at_the_owner_handshake() {
    use plexus::tls::Listen;
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("relay.key");
    fs::write(&key, [99u8; 32]).unwrap();
    let owner = Identity::from_key_file(key).unwrap();
    let mut server = plexus::Server::new();
    server.hello("unrelated");
    let address = Listen::new(&owner, [owner.principal()])
        .unwrap()
        .spawn("127.0.0.1:0".parse().unwrap(), std::sync::Arc::new(server))
        .await
        .unwrap();
    fs::write(dir.path().join("terminal.port"), address.port().to_string()).unwrap();
    let command = tokio::process::Command::new(env!("CARGO_BIN_EXE_locus"))
        .args(["join", "1", "--data"])
        .arg(dir.path())
        .kill_on_drop(true)
        .output();
    let result = tokio::time::timeout(LIMIT, command).await.unwrap().unwrap();
    let message = String::from_utf8_lossy(&result.stderr);
    assert!(!result.status.success());
    assert!(
        message.contains(Dispatch::HASH) && message.contains("unrelated"),
        "{message}"
    );
}

const HISTORY_ID: &str = "77777777-4444-4444-aaaa-222222222222";

// Both harness profiles resolve under the fixture, never the process environment.
fn history_host(dir: &Path) -> Locus {
    let root = dir.join(".claude/projects/demo");
    fs::create_dir_all(&root).unwrap();
    for path in [".claude", ".claude/projects", ".claude/projects/demo"] {
        fs::set_permissions(dir.join(path), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let prompt = json!({"sessionId":HISTORY_ID, "type":"user", "message":{"role":"user","content":"Review demo"}});
    let file = root.join(format!("{HISTORY_ID}.jsonl"));
    fs::write(&file, format!("{prompt}\n")).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(
        dir.join("locus.json"),
        json!({"env":{"HOME":dir}}).to_string(),
    )
    .unwrap();
    let machine = Identity::generate().unwrap();
    let relay = Identity::generate().unwrap();
    Locus::open(dir, &machine, relay.principal(), "person", "work").unwrap()
}

#[tokio::test]
async fn machine_owner_history_does_not_enable_the_shared_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let host = history_host(dir.path());
    let owner = assert_dispatch_only(host.owner_server(), Dispatch::HASH).await;
    let client = Dispatch::client(owner);
    let page = client.history(None, None, 10).await.unwrap();
    assert_eq!(page.sessions.len(), 1);
    let saved = &page.sessions[0];
    assert_eq!(saved.agent, "claude");
    assert_eq!(saved.title, "Review demo");
    let thread = client
        .conversation(saved.reference.clone(), None, 10)
        .await
        .unwrap();
    assert_eq!(thread.messages.len(), 1);
    assert_eq!(thread.messages[0].session, saved.reference);

    // Sharing the registry and even knowing the opaque reference confers
    // no access on the plain paired server.
    let paired = assert_dispatch_only(
        plexus_locus::paired_server(host.shared_terminal()),
        plexus_locus::echo::HASH,
    )
    .await;
    for (method, args) in [
        ("dispatch.history", json!({"limit":10})),
        (
            "dispatch.conversation",
            json!({"reference":saved.reference,"limit":10}),
        ),
    ] {
        let error = paired.call(method, args).await.unwrap_err();
        assert_eq!(error.code(), Some("refused"), "{method}: {error}");
    }
}

#[tokio::test]
async fn private_history_stays_on_the_signed_owners_terminal_channel() {
    use ed25519_dalek::SigningKey;
    use plexus_permissions::computer::Delegation;

    let dir = tempfile::tempdir().unwrap();
    let host = history_host(dir.path());
    let issuer = SigningKey::from_bytes(&[71; 32]);
    let key = format!("key:{}", hex::encode(issuer.verifying_key().as_bytes()));
    let mut known = String::new();
    for (workload, owner, write, allowed) in [
        ("paired", true, true, true),
        ("terminal.read", true, true, true),
        ("paired", false, true, false),
        ("terminal.read", false, true, false),
        ("paired", true, false, true),
        ("terminal.read", true, false, true),
        ("terminal.read", false, false, false),
        ("desktop.view", true, true, false),
    ] {
        let mut permit = Permit {
            harness_history: owner,
            computer_peers: Default::default(),
            provider_peers: Default::default(),
            group: "studio".into(),
            user: "person".into(),
            browser: "key:browser".into(),
            host: "machine".into(),
            generation: "current".into(),
            revision: 0,
            operations: ["terminal.read".into(), "desktop.view".into()].into(),
        };
        if write {
            permit.operations.insert("terminal.write".into());
        }
        if !write {
            permit.operations.insert("terminal.history".into());
        }
        let nonce = "ae".repeat(32);
        let signed = Delegation::issue(&issuer, permit, nonce.clone()).unwrap();
        let permit = signed
            .check(&key, nonce, "machine", "person", "key:browser")
            .unwrap();
        let (conn, _lifetime) = private_channel(&host, dir.path(), permit, workload).await;
        let access = read(&conn, "computer.access").await;
        assert_eq!(access["canWrite"], write && workload != "desktop.view");
        assert_eq!(
            access.get("canReadHistory"),
            allowed.then_some(&json!(true))
        );
        let list = json!({"agent":"claude","limit":10});
        if !allowed || !write {
            for (method, args) in [
                ("dispatch.adopt", json!({"reference":known})),
                ("dispatch.assign", json!({"id":"stale","started":1,"nonce":"forged"})),
                ("dispatch.submit", json!({"turn":"forged","text":"hello"})),
                ("dispatch.replicate", json!({"proof":"forged"})),
            ] {
                let error = conn.call(method, args).await.unwrap_err();
                assert_eq!(error.code(), Some("forbidden"), "{workload} {method}");
            }
        }
        if allowed {
            assert_eq!(read(&conn, "dispatch.threads").await, json!([]));
            let raw = conn.call("dispatch.history", list).await.unwrap();
            let page: Value = serde_json::from_str(raw.get()).unwrap();
            assert_eq!(page["sessions"].as_array().unwrap().len(), 1);
            let session = &page["sessions"][0];
            assert_eq!(session["title"], "Review demo");
            assert!(!raw.get().contains(HISTORY_ID));
            known = session["reference"].as_str().unwrap().into();
            let args = json!({"reference":known,"limit":10});
            let raw = conn.call("dispatch.conversation", args).await.unwrap();
            let thread: Value = serde_json::from_str(raw.get()).unwrap();
            assert_eq!(
                thread["messages"][0]["response"]["user.message"]["text"],
                "Review demo"
            );
            assert_eq!(thread["messages"][0]["session"], known);
        } else {
            // A previously learned reference never authorizes a new channel.
            assert!(!known.is_empty());
            for (method, args) in [
                ("dispatch.history", list),
                ("dispatch.threads", json!({})),
                ("dispatch.thread", json!({"conversation":"stale","limit":10})),
                ("dispatch.delivery", json!({"turn":"stale"})),
                (
                    "dispatch.conversation",
                    json!({"reference":known,"limit":10}),
                ),
            ] {
                let error = conn.call(method, args).await.unwrap_err();
                assert_eq!(error.code(), Some("forbidden"), "{workload} {method}");
            }
        }
    }
}
