//! Restart the real Locus process around disposable local agents. The test
//! supplies its own owner key, disconnected door, HOME and observer socket.
#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

use ed25519_dalek::{Signature, SigningKey};
use futures::{SinkExt, StreamExt};
use plexus::{
    Connection, PeerInterface,
    tls::{Dial, Identity},
};
use plexus_dispatch::{
    Dispatch,
    dispatch::{AgentInput, Session},
};
use plexus_permissions::computer::{Delegation, Permit};
use serde_json::{Value, json};
use tokio::{
    net::{TcpListener, UnixListener},
    time::{sleep, timeout},
};
use tokio_tungstenite::{accept_async, tungstenite::Message};

type Client = <Dispatch as PeerInterface>::Client;
const LIMIT: Duration = Duration::from_secs(8);
const CODEX_ID: &str = "aaaaaaaa-aaaa-4000-8000-aaaaaaaaaaaa";
const OLD_ID: &str = "bbbbbbbb-bbbb-4000-8000-bbbbbbbbbbbb";
const OLD_NATIVE: &str = "cccccccc-cccc-4000-8000-cccccccccccc";

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Machine {
    files: tempfile::TempDir,
    door: TcpListener,
    upstream: Identity,
}

impl Machine {
    async fn new() -> Self {
        let files = tempfile::tempdir().unwrap();
        let home = files.path();
        fs::write(home.join("relay.key"), [42u8; 32]).unwrap();
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/restore.py");
        let program = |agent: &str| {
            json!({
                "agent":agent,"screen":agent=="codex",
                "argv":["/usr/bin/python3","-B",script,agent]
            })
        };
        let config = json!({
            "remember_agents":true, "folders":[home],
            "programs":{"writer":program("claude"), "code":program("codex")},
            "env":{"HOME":home,"TEST_CODEX_ID":CODEX_ID}
        });
        fs::write(home.join("locus.json"), config.to_string()).unwrap();
        Self {
            files,
            door: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            upstream: Identity::generate().unwrap(),
        }
    }

    fn home(&self) -> &Path {
        self.files.path()
    }

    fn cwd(&self) -> String {
        self.home().canonicalize().unwrap().display().to_string()
    }

    fn saved(&self, id: &str) -> PathBuf {
        self.home().join("agent-sessions").join(id)
    }

    fn checkpoint(&self, id: &str) -> Value {
        serde_json::from_slice(&fs::read(self.saved(id)).unwrap()).unwrap()
    }

    fn persist(&self, record: &Value) {
        let path = self.saved(record["id"].as_str().unwrap());
        fs::DirBuilder::new().recursive(true).mode(0o700).create(path.parent().unwrap()).unwrap();
        fs::write(&path, record.to_string()).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn legacy(&self) -> Value {
        json!({"id":OLD_ID,"agent":"claude","started":1234,"kind":"writer","cwd":self.cwd(),"native":OLD_NATIVE})
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_relay"));
        command
            .env_clear()
            .env("HOME", self.home())
            .env("TMPDIR", self.home())
            .current_dir(self.home())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        command
    }

    fn daemon(&self) -> Daemon {
        let child = self
            .command()
            .args([
                "--destination",
                "test",
                "--server-key",
                self.upstream.principal(),
                "--user",
                "tester",
                "--url",
            ])
            .arg(format!("wss://{}/", self.door.local_addr().unwrap()))
            .arg("--data")
            .arg(self.home())
            .spawn()
            .unwrap();
        Daemon(child)
    }

    async fn connect(&self) -> Client {
        let key = Identity::from_key_file(self.home().join("relay.key")).unwrap();
        let dial = Dial::new(&key, key.principal()).unwrap();
        timeout(LIMIT, async {
            loop {
                // A previous daemon may have left a stale port number.
                if let Ok(port) = fs::read_to_string(self.home().join("terminal.port"))
                    && let Ok(port) = port.trim().parse::<u16>()
                    && let Ok((wire, _)) = dial.connect(&format!("wss://127.0.0.1:{port}/")).await
                {
                    let (conn, driver) = Connection::new(wire, Some(Dispatch::HASH));
                    tokio::spawn(driver);
                    conn.ready().await.unwrap();
                    return Dispatch::client(conn);
                }
                sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("no machine-key listener")
    }

    // Repeatedly reject the connection at the local fixture door. A daemon
    // may try its network connection many times without restarting an agent.
    async fn reconnect(&self) {
        for _ in 0..2 {
            drop(timeout(LIMIT, self.door.accept()).await.expect("door retry").unwrap());
        }
    }

    fn records(&self) -> Vec<Value> {
        fs::read_to_string(self.home().join("events.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect()
    }

    async fn wait_for(&self, event: &Value) {
        timeout(LIMIT, async {
            while !self.records().contains(event) {
                sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("missing {event}, observed {:?}", self.records()));
    }
}

async fn start(client: &Client, machine: &Machine, kind: &str) -> Session {
    let s = client.start(kind.into(), machine.cwd(), None, None, None, None).await.unwrap();
    timeout(LIMIT, async {
        while !machine.saved(&s.id).exists() {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("native resume checkpoint");
    let native = machine.checkpoint(&s.id)["native"].clone();
    machine.wait_for(&json!(["start", s.agent, native])).await;
    s
}

async fn codex_observer(listener: UnixListener, attached: tokio::sync::mpsc::UnboundedSender<()>) {
    // The daemon attaches a new observer to the same native thread on
    // startup. No turn/start or synthetic input is needed to recover it.
    while let Ok((stream, _)) = listener.accept().await {
        let mut ws = accept_async(stream).await.unwrap();
        while let Some(Ok(msg)) = ws.next().await {
            if !msg.is_text() {
                continue;
            }
            let req: Value = serde_json::from_str(msg.to_text().unwrap()).unwrap();
            let result = match req["method"].as_str().unwrap() {
                "initialize" => json!({}),
                "initialized" => continue,
                "thread/loaded/list" => json!({"data":[CODEX_ID]}),
                "thread/resume" => {
                    assert_eq!(req["params"]["threadId"], CODEX_ID);
                    attached.send(()).unwrap();
                    json!({"thread":{"id":CODEX_ID,"turns":[]}})
                }
                other => panic!("unexpected observer method {other}"),
            };
            let answer = json!({"id":req["id"],"result":result});
            if ws.send(Message::text(answer.to_string())).await.is_err() {
                break;
            }
        }
    }
}

#[tokio::test]
async fn daemon_restores_both_harnesses_once_without_replaying_user_input() {
    let m = Machine::new().await;
    let rpc = UnixListener::bind(m.home().join("observer.sock")).unwrap();
    let (attached, mut observed) = tokio::sync::mpsc::unbounded_channel();
    let observer = tokio::spawn(codex_observer(rpc, attached));
    let first = m.daemon();
    let client = m.connect().await;
    let claude = start(&client, &m, "writer").await;
    let codex = start(&client, &m, "code").await;
    timeout(LIMIT, observed.recv()).await.unwrap().unwrap();
    let native = m.checkpoint(&claude.id)["native"].clone();
    assert_ne!(native, claude.id);
    assert_eq!(m.checkpoint(&codex.id)["native"], CODEX_ID);
    for session in [&claude, &codex] {
        assert_eq!(m.checkpoint(&session.id)["running"], true);
    }
    client.send(claude.id.clone(), AgentInput::Prompt("disposable turn".into())).await.unwrap();
    m.wait_for(&json!(["input", "claude", native])).await;
    assert_eq!(m.records().len(), 3);
    drop(client);
    drop(first);

    // No browser is connected. Restoration must precede a user action.
    let second = m.daemon();
    m.wait_for(&json!(["resume", "claude", native])).await;
    m.wait_for(&json!(["resume", "codex", CODEX_ID])).await;
    timeout(LIMIT, observed.recv()).await.unwrap().unwrap();
    let client = m.connect().await;
    let rows = client.sessions().await.unwrap();
    assert_eq!(rows.len(), 2);
    for original in [&claude, &codex] {
        let row = rows.iter().find(|s| s.id == original.id).unwrap();
        assert!(row.alive);
        assert_eq!(row.agent, original.agent);
        assert_eq!(row.kind, original.kind);
        assert_eq!(row.started, original.started);
        assert_eq!(row.cwd, original.cwd);
        assert_ne!(row.pid, original.pid);
        assert!(
            client.start(format!("resume:{}", row.id), String::new(), None, None, None, None).await.is_err()
        );
    }
    assert_eq!(m.checkpoint(&claude.id)["native"], native);
    assert_eq!(m.checkpoint(&codex.id)["native"], CODEX_ID);
    drop(client);

    // Simulate both an owner reconnect and a rejected upstream door.
    m.reconnect().await;
    let reconnected = m.connect().await;
    let again = reconnected.sessions().await.unwrap();
    assert_eq!(again.len(), rows.len());
    for row in &rows {
        assert!(again.iter().any(|s| s.id == row.id && s.pid == row.pid && s.alive));
    }
    assert_eq!(m.records().len(), 5, "unexpected launch or stdin replay: {:?}", m.records());
    for row in rows {
        reconnected.stop(row.id).await.unwrap();
    }
    drop(second);
    observer.abort();
    let _ = observer.await;
}

#[tokio::test]
async fn stopped_and_legacy_handles_remain_manual_across_reconnects_and_restart() {
    let m = Machine::new().await;
    m.persist(&m.legacy());
    let first = m.daemon();
    let client = m.connect().await;
    let stopped = start(&client, &m, "writer").await;
    assert!(!client.stop(stopped.id.clone()).await.unwrap().alive);
    assert_eq!(m.checkpoint(&stopped.id)["running"], false);
    drop(client);
    drop(first);
    let _second = m.daemon();
    let client = m.connect().await;
    m.reconnect().await;
    let rows = client.sessions().await.unwrap();
    assert_eq!(rows.len(), 2);
    for id in [OLD_ID, stopped.id.as_str()] {
        assert!(rows.iter().any(|s| s.id == id && !s.alive && s.kind == format!("resume:{id}")));
    }
    assert_eq!(m.records().len(), 1);
    let manual =
        client.start(format!("resume:{OLD_ID}"), String::new(), None, None, None, None).await.unwrap();
    assert_eq!(manual.id, OLD_ID);
    m.wait_for(&json!(["resume", "claude", OLD_NATIVE])).await;
    assert_eq!(m.records().len(), 2);
    client.stop(manual.id).await.unwrap();
}

#[tokio::test]
async fn explicit_restart_opt_out_keeps_running_handles_available_for_manual_resume() {
    let m = Machine::new().await;
    let config = m.home().join("locus.json");
    let mut settings: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    settings["restart_agents"] = json!(false);
    fs::write(config, settings.to_string()).unwrap();
    let mut running = m.legacy();
    running["running"] = json!(true);
    m.persist(&running);
    let _daemon = m.daemon();
    let client = m.connect().await;
    m.reconnect().await;
    let rows = client.sessions().await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].kind, format!("resume:{OLD_ID}"));
    assert!(!rows[0].alive);
    assert!(m.records().is_empty());
    client.start(rows[0].kind.clone(), String::new(), None, None, None, None).await.unwrap();
    m.wait_for(&json!(["resume", "claude", OLD_NATIVE])).await;
    client.stop(OLD_ID.into()).await.unwrap();
}

#[tokio::test]
async fn concurrent_daemons_can_only_restore_after_acquiring_the_destination_lease() {
    let m = Machine::new().await;
    let mut running = m.legacy();
    running["running"] = json!(true);
    m.persist(&running);
    let lease = fs::File::create(m.home().join("terminal.port")).unwrap();
    lease.try_lock().unwrap();
    let mut blocked = m.daemon();
    timeout(LIMIT, async {
        while blocked.0.try_wait().unwrap().is_none() {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("daemon must refuse an existing listener lock");
    assert!(!blocked.0.wait().unwrap().success());
    assert!(m.records().is_empty());
    drop(lease);

    let mut a = m.daemon();
    let mut b = m.daemon();
    let client = m.connect().await;
    timeout(LIMIT, async {
        while a.0.try_wait().unwrap().is_none() && b.0.try_wait().unwrap().is_none() {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("both daemons are still running");
    m.wait_for(&json!(["resume", "claude", OLD_NATIVE])).await;
    m.reconnect().await;
    let rows = client.sessions().await.unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].alive);
    assert_eq!(rows[0].id, OLD_ID);
    let statuses = [a.0.try_wait().unwrap(), b.0.try_wait().unwrap()];
    assert_eq!(statuses.iter().filter(|s| s.is_none()).count(), 1);
    assert!(!statuses.into_iter().flatten().next().unwrap().success());
    assert_eq!(m.records(), [json!(["resume", "claude", OLD_NATIVE])]);
    client.stop(OLD_ID.into()).await.unwrap();
}

#[tokio::test]
async fn an_explicit_resume_and_two_startup_requests_consume_one_handle() {
    let m = Machine::new().await;
    let mut running = m.legacy();
    running["running"] = json!(true);
    m.persist(&running);
    let owner = Identity::from_key_file(m.home().join("relay.key")).unwrap();
    let local =
        plexus_locus::Locus::open(m.home(), &owner, m.upstream.principal(), "tester", "test").unwrap();
    let terminal = local.shared_terminal();
    assert!(!terminal.sessions()[0].alive);
    assert_eq!(terminal.with_write_access(|| false).restore_agents().await, 0);
    assert!(m.records().is_empty());

    let other = local.shared_terminal();
    let (first, second, manual) = tokio::join!(
        terminal.restore_agents(),
        other.restore_agents(),
        terminal.start(format!("resume:{OLD_ID}"), String::new(), None, None, None, None),
    );
    assert_eq!(first + second + usize::from(manual.is_ok()), 1);
    assert_eq!(other.restore_agents().await, 0);
    m.wait_for(&json!(["resume", "claude", OLD_NATIVE])).await;
    let rows = terminal.sessions();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].alive);
    assert_eq!(rows[0].id, OLD_ID);
    assert_eq!(rows[0].started, 1234);
    terminal.stop(OLD_ID.into()).await.unwrap();
    assert_eq!(m.records(), [json!(["resume", "claude", OLD_NATIVE])]);
}

#[tokio::test]
async fn public_resume_restores_without_waiting_for_a_browser_or_redial() {
    let m = Machine::new().await;
    let key = Identity::from_key_file(m.home().join("relay.key")).unwrap();
    let origin = format!("http://localhost:{}", m.door.local_addr().unwrap().port());
    plexus_locus::pairing::issue(m.home(), "test", key.principal(), &origin).unwrap();
    fs::write(m.home().join("account"), "fixture-only").unwrap();
    let mut running = m.legacy();
    running["running"] = json!(true);
    m.persist(&running);
    let child = m
        .command()
        .args([
            "resume",
            "--name",
            "test",
            "--origin",
            &origin,
            "--server-key",
            m.upstream.principal(),
            "--data",
        ])
        .arg(m.home())
        .spawn()
        .unwrap();
    let _daemon = Daemon(child);
    m.wait_for(&json!(["resume", "claude", OLD_NATIVE])).await;
    let client = m.connect().await;
    let rows = client.sessions().await.unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].alive);
    assert_eq!(rows[0].id, OLD_ID);
    assert_eq!(m.records(), [json!(["resume", "claude", OLD_NATIVE])]);
    client.stop(OLD_ID.into()).await.unwrap();
}

#[tokio::test]
async fn first_device_bootstrap_can_lock_a_fresh_profile_using_an_external_fixture_key() {
    let m = Machine::new().await;
    let profile = m.home().join("fresh").join("profile");
    let child = m
        .command()
        .env("RELAY_FIRST_DEVICE_ORIGIN", "http://localhost:43117")
        .args(["--destination", "test", "--server-key", m.upstream.principal(), "--user", "tester", "--url"])
        .arg(format!("wss://{}/", m.door.local_addr().unwrap()))
        .arg("--key-file")
        .arg(m.home().join("relay.key"))
        .arg("--data")
        .arg(&profile)
        .spawn()
        .unwrap();
    let mut daemon = Daemon(child);
    timeout(LIMIT, async {
        while !profile.join("terminal.port").exists() {
            assert!(daemon.0.try_wait().unwrap().is_none(), "fresh profile startup failed");
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(fs::metadata(profile).unwrap().permissions().mode() & 0o077, 0);
}

async fn group_request(
    socket: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
    request: &Value,
) -> Value {
    socket.send(Message::text(request.to_string())).await.unwrap();
    let reply = socket.next().await.unwrap().unwrap();
    serde_json::from_str(reply.to_text().unwrap()).unwrap()
}

fn permit_for_group() -> Permit {
    let principal = |n| plexus_mls::principal(SigningKey::from_bytes(&[n; 32]).verifying_key().as_bytes());
    Permit {
        group: "fixture".into(),
        user: "person:fixture".into(),
        browser: principal(43),
        host: principal(42),
        generation: "demo".into(),
        revision: 4,
        computer_peers: Default::default(),
        provider_peers: Default::default(),
        harness_history: false,
        operations: ["terminal.read".into(), "terminal.write".into()].into(),
    }
}

// Both the door and the authenticated browser must approve each fresh
// opening. Exercise real signatures and MLS packages on both directions.
fn signed_open(issuer: &SigningKey, policy: &Value, index: usize, write: bool) -> Value {
    use plexus::Caller;
    use plexus_mls::workload::{Direction, Pending, intent};
    use plexus_permissions::{
        Lease,
        authority::{AuthorityContext, Opening, Scope},
    };
    use std::time::{SystemTime, UNIX_EPOCH};
    let id = format!("{}{:032x}", policy["prefix"].as_str().unwrap(), index);
    let browser = SigningKey::from_bytes(&[43u8; 32]);
    let host = SigningKey::from_bytes(&[42u8; 32]).verifying_key().to_bytes();
    let mut permit = permit_for_group();
    if !write {
        permit.operations.remove("terminal.write");
    }
    let mut ctx = AuthorityContext::new(&Caller::new(&permit.browser), Lease::until(std::future::pending()));
    for actor in [&permit.user, &permit.host, "app:menger", "service:terminal"] {
        ctx.include(&Caller::new(actor));
    }
    let side = |method: &str, direction, offset: usize| {
        let scope = Scope {
            group: permit.group.clone(),
            host: permit.host.clone(),
            method: method.into(),
            target: Value::Null,
        };
        let pending = Pending::new(&browser.to_bytes(), host, &scope, direction).unwrap();
        let issued = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        let opening = Opening {
            nonce: format!("{id}.{method}"),
            issued,
            expires: issued + 30,
            revision: policy["terminal.read"][offset].as_u64().unwrap() as u32,
            signature: String::new(),
        }
        .sign(&browser, &ctx, &scope, &[], &intent(direction, pending.package()))
        .unwrap();
        json!({"opening":opening, "package":hex::encode(pending.package())})
    };
    json!({"op":"open","workload":"terminal.read","id":id,
         "user":permit.user,"browser":permit.browser,
         "read":side("terminal.read.output",Direction::Read,0),
         "write":side("terminal.read.input",Direction::Write,1),
         "delegation":Delegation::issue(issuer,permit.clone(),id.clone()).unwrap()})
}

async fn group_admission(mode: &str, allow_write: bool, expect_resume: bool) {
    let issuer = SigningKey::from_bytes(&[62; 32]);
    let m = Machine::new().await;
    let mut saved = m.legacy();
    saved["running"] = json!(true);
    m.persist(&saved);
    let address = m.door.local_addr().unwrap();
    let child = m
        .command()
        .args([
            "group",
            "--origin",
            &format!("http://{address}"),
            "--group",
            "fixture",
            "--mode",
            mode,
            "--server-key",
            &plexus_mls::principal(issuer.verifying_key().as_bytes()),
        ])
        .arg("--key-file")
        .arg(m.home().join("relay.key"))
        .arg("--data")
        .arg(m.home())
        .spawn()
        .unwrap();
    let _daemon = Daemon(child);
    let mut socket = accept_async(m.door.accept().await.unwrap().0).await.unwrap();
    let challenge = "7d".repeat(32);
    socket.send(Message::text(challenge.clone())).await.unwrap();
    let identity = socket.next().await.unwrap().unwrap();
    let identity: Value = serde_json::from_str(identity.to_text().unwrap()).unwrap();
    let key = SigningKey::from_bytes(&[42u8; 32]).verifying_key();
    let host = plexus_mls::principal(key.as_bytes());
    assert_eq!(identity["host"], host);
    assert_eq!(identity["group"], "fixture");
    let proof = serde_json::to_vec(&(
        "locus/group-host",
        simple_relay::door::COMPUTER_VERSION,
        format!("ws://{address}/group-host/v1"),
        challenge,
        "fixture",
        &host,
    ))
    .unwrap();
    let signature = hex::decode(identity["signature"].as_str().unwrap()).unwrap();
    key.verify_strict(&proof, &Signature::from_slice(&signature).unwrap()).unwrap();

    // A second direct daemon cannot race an as-yet-unadmitted group host
    // for the same profile. Starting one would bypass the group policy.
    let mut blocked = m.daemon();
    while blocked.0.try_wait().unwrap().is_none() {
        sleep(Duration::from_millis(15)).await;
    }
    assert!(!blocked.0.wait().unwrap().success());
    assert!(m.records().is_empty());

    let browser = permit_for_group().browser;
    let actors = json!([host, "app:menger", "service:terminal", "person:fixture", browser]);
    let policy = json!({"op":"policy","cap":false,"actors":[],"generation":"demo","revision":4,"operations":{
        "terminal.read":{"cap":true,"actors":actors},
        "terminal.write":{"cap":allow_write,"actors":actors}
    }});
    for request in [&policy, &json!({"op":"ping"})] {
        assert!(group_request(&mut socket, request).await["ok"].is_object());
    }
    let registration = group_request(&mut socket, &policy).await["ok"].clone();
    let mut tampered = signed_open(&issuer, &registration, 1, true);
    tampered["delegation"]["permit"]["user"] = json!("other");
    assert_eq!(group_request(&mut socket, &tampered).await["denied"], true);
    let reader = signed_open(&issuer, &registration, 2, false);
    assert_eq!(group_request(&mut socket, &reader).await["ok"]["canWrite"], false);
    sleep(Duration::from_millis(80)).await;
    assert!(m.records().is_empty(), "a policy or a read-only grant must not auto-start");
    let writer = signed_open(&issuer, &registration, 3, true);
    assert_eq!(group_request(&mut socket, &writer).await["ok"]["canWrite"], expect_resume);
    let event = json!(["resume", "claude", OLD_NATIVE]);
    if expect_resume {
        m.wait_for(&event).await;
    }
    // A second writer and a policy refresh must not repeat startup.
    let another = signed_open(&issuer, &registration, 4, true);
    assert_eq!(group_request(&mut socket, &another).await["ok"]["canWrite"], expect_resume);
    assert!(group_request(&mut socket, &policy).await["ok"].is_object());
    sleep(Duration::from_millis(80)).await;
    if expect_resume {
        assert_eq!(m.records(), [event]);
    } else {
        assert!(m.records().is_empty());
    }
}

#[tokio::test]
async fn standalone_group_requires_registration_and_both_local_and_remote_terminal_write() {
    for (mode, allow_write, expected) in [
        ("terminal.read", true, false),
        ("terminal.read,terminal.write", false, false),
        ("terminal.read,terminal.write", true, true),
    ] {
        timeout(LIMIT, group_admission(mode, allow_write, expected))
            .await
            .expect("standalone group admission");
    }
}

#[tokio::test]
async fn revoked_group_grant_cannot_start_an_agent_or_consume_the_next_valid_startup() {
    use plexus_locus::computer::{Services, admitted_server};
    let m = Machine::new().await;
    let mut running = m.legacy();
    running["running"] = json!(true);
    m.persist(&running);
    let owner = Identity::from_key_file(m.home().join("relay.key")).unwrap();
    let local =
        plexus_locus::Locus::open(m.home(), &owner, m.upstream.principal(), "tester", "test").unwrap();
    let (_life, closed) = tokio::sync::watch::channel(());
    let (revoke, revoked) = tokio::sync::oneshot::channel();
    let lease = plexus::PeerLease::until(async move {
        let _ = revoked.await;
    });
    let (_server, scoped) = admitted_server(
        permit_for_group(),
        "terminal.read".into(),
        "s".into(),
        lease.clone(),
        Services {
            terminal: local.shared_terminal(),
            profiles: Default::default(),
            desktop: plexus_desktop::Policy::new(m.home()),
        },
        closed,
        None,
    );
    revoke.send(()).unwrap();
    timeout(LIMIT, lease.revoked()).await.unwrap();
    assert_eq!(scoped.restore_agents().await, 0);
    assert!(m.records().is_empty());
    let owner = local.shared_terminal();
    assert_eq!(owner.restore_agents().await, 1);
    m.wait_for(&json!(["resume", "claude", OLD_NATIVE])).await;
    owner.stop(OLD_ID.into()).await.unwrap();
}
