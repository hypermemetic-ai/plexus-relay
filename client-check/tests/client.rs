//! LTRANSPORT-10, "the client alone": a crate that depends on `plexus-relay`
//! with `default-features = false` calls a running relay with its typed
//! clients, and its tree holds no `rusqlite`.
//!
//! The relay is the `simple-relay` binary, built with the server in a target
//! of its own (this crate cannot link it: that is the point), or the one
//! `SIMPLE_RELAY_BIN` names.
use client_check::{
    DoorClient, EntryPage, InboxError, LocalInbox, OutboxClient, RelayClient, SimpleInbox, clients,
    door_interface, relay_door::RelayDoor, simple_inbox,
};
use futures::future::LocalBoxFuture;
use plexus::{
    Bytes, Caller, Connection, PeerInterface, Server,
    peer::{self, Side},
    tls::{Dial, Identity},
};
use std::{
    io::Read,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, Command},
    sync::mpsc,
    time::{sleep, timeout},
};

const WORKSPACE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");

fn relay_binary() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        if let Some(bin) = std::env::var_os("SIMPLE_RELAY_BIN") {
            return PathBuf::from(bin);
        }
        // A target of its own: the one this test runs from is held by the
        // cargo that runs it.
        let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("relay-build");
        let ok = std::process::Command::new(env!("CARGO"))
            .current_dir(WORKSPACE)
            .args([
                "build",
                "--locked",
                "-p",
                "plexus-relay",
                "--bin",
                "simple-relay",
            ])
            .arg("--target-dir")
            .arg(&target)
            .status()
            .unwrap();
        assert!(ok.success(), "building simple-relay with the server");
        target.join("debug/simple-relay")
    })
}

struct Key {
    identity: Identity,
    file: PathBuf,
}

impl Key {
    fn new(dir: &Path, name: &str) -> Self {
        let mut seed = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut seed)
            .unwrap();
        let file = dir.join(name);
        std::fs::write(&file, seed).unwrap();
        Self {
            identity: Identity::from_key_file(&file).unwrap(),
            file,
        }
    }

    fn pin(&self) -> &str {
        self.identity.principal()
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The relay, its pinned WSS URL and its door's.
async fn start(dir: &Path, relay: &Key, people: &[&Key]) -> (Child, String, String) {
    let door = format!("127.0.0.1:{}", free_port());
    let mut command = Command::new(relay_binary());
    command
        .args(["--wss", "127.0.0.1:0", "--key-file"])
        .arg(&relay.file)
        .arg("--data")
        .arg(dir.join("data"))
        .env("SIMPLE_RELAY_DOOR", &door)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .kill_on_drop(true);
    for person in people {
        command.args(["--allow-key", person.pin()]);
    }
    let mut child = command.spawn().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let url = timeout(Duration::from_secs(10), lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .expect("the relay prints its WSS URL");
    assert!(url.starts_with("wss://"), "{url}");
    (child, url, format!("wss://{door}/"))
}

async fn dial(me: &Key, relay: &Key, url: &str) -> Connection {
    let (channel, peer) = Dial::new(&me.identity, relay.pin())
        .unwrap()
        .connect(url)
        .await
        .unwrap();
    assert_eq!(peer, relay.pin());
    let (conn, driver) = Connection::new(channel, None);
    tokio::spawn(driver);
    conn
}

/// A destination's inbox: what the relay delivers, in order.
struct Received(Mutex<u64>, mpsc::UnboundedSender<Bytes>);

impl LocalInbox for Received {
    fn position(&self, _: u64) -> Result<u64, InboxError> {
        Ok(*self.0.lock().unwrap())
    }

    fn gap(&self, _: u64) -> Result<u64, InboxError> {
        Err(InboxError::UnexpectedOffset)
    }

    fn keep(&self, offset: u64, sealed: Bytes) -> LocalBoxFuture<'_, Result<u64, InboxError>> {
        Box::pin(async move {
            let mut kept = self.0.lock().unwrap();
            if offset != *kept + 1 {
                return Err(InboxError::UnexpectedOffset);
            }
            *kept = offset;
            let _ = self.1.send(sealed);
            Ok(offset)
        })
    }
}

/// The destination dials the door, serves its inbox there and takes the door's client.
async fn open_door(
    me: &Key,
    relay: &Key,
    url: &str,
    user: &str,
    destination: &str,
) -> (DoorClient, mpsc::UnboundedReceiver<Bytes>) {
    let dial = Dial::new(&me.identity, relay.pin()).unwrap();
    let mut tries = 0;
    let (channel, key) = loop {
        match dial.connect(url).await {
            Ok(dialed) => break dialed,
            Err(error) if tries < 50 => {
                tries += 1;
                let _ = error;
                sleep(Duration::from_millis(100)).await;
            }
            Err(error) => panic!("the door never opened: {error}"),
        }
    };
    let (sender, received) = mpsc::unbounded_channel();
    let mut inbox = Server::new();
    simple_inbox::serve(
        SimpleInbox::new(key.clone(), Received(Mutex::new(0), sender)),
        &mut inbox,
        SimpleInbox::NAMESPACE,
    );
    let (conn, driver) = peer::connect(
        channel,
        Side::Dial,
        Caller::new(key),
        Arc::new(inbox),
        &door_interface(user, destination),
    )
    .await
    .unwrap();
    tokio::spawn(driver);
    (RelayDoor::client(conn), received)
}

async fn read_outbox(outbox: &OutboxClient) -> EntryPage {
    outbox.read(0, 10).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_client_alone_calls_find_and_an_outboxs_read_on_a_running_relay() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let (relay, alice, laptop) = (
        Key::new(dir.path(), "relay.key"),
        Key::new(dir.path(), "alice.key"),
        Key::new(dir.path(), "laptop.key"),
    );
    let (_service, url, door) = start(dir.path(), &relay, &[&alice]).await;
    let conn = dial(&alice, &relay, &url).await;
    let simple_relay: RelayClient = clients::relay(&conn);

    let accepted = simple_relay
        .accept("laptop".into(), laptop.pin().into())
        .await
        .unwrap();
    assert_eq!(accepted.user, alice.pin());
    assert_eq!(accepted.destination, "laptop");

    // simple_relay.find answers, typed.
    let page = simple_relay
        .find(None, Some("laptop".into()), None, 10)
        .await
        .unwrap();
    let names: Vec<_> = page.items.iter().map(|d| d.destination.as_str()).collect();
    assert_eq!(names, ["laptop"]);
    assert_eq!(page.items[0].user, alice.pin());
    assert!(page.next.is_none());

    // An outbox's read answers, into outbox's wire types: empty, then what
    // the destination posted through the door's client.
    let outbox = clients::outbox(&conn, alice.pin(), "laptop").unwrap();
    assert!(read_outbox(&outbox).await.items.is_empty());
    let (door, mut delivered) = open_door(&laptop, &relay, &door, alice.pin(), "laptop").await;
    assert_eq!(door.post(vec![1, 2, 3]).await.unwrap(), 1);
    let page = read_outbox(&outbox).await;
    assert_eq!(page.items.len(), 1);
    assert_eq!(
        (page.items[0].offset, &page.items[0].sealed),
        (1, &vec![1, 2, 3])
    );

    // And the other way: simple_relay.send reaches the destination's SimpleInbox.
    assert_eq!(
        simple_relay
            .send("laptop".into(), vec![9, 9])
            .await
            .unwrap(),
        1
    );
    let got = timeout(Duration::from_secs(10), delivered.recv())
        .await
        .expect("the relay delivers to the inbox")
        .unwrap();
    assert_eq!(got, vec![9, 9]);

    // A typed refusal is the relay's own.
    let refused = simple_relay
        .accept("laptop".into(), "not-a-key".into())
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Some("invalid-admission"));
}

#[test]
fn rusqlite_is_not_in_the_clients_tree() {
    let output = std::process::Command::new(env!("CARGO"))
        .current_dir(WORKSPACE)
        .args([
            "tree",
            "--locked",
            "-p",
            env!("CARGO_PKG_NAME"),
            "-e",
            "normal",
            "--prefix",
            "none",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let tree = String::from_utf8(output.stdout).unwrap();
    assert!(
        tree.lines().any(|l| l.starts_with("plexus-relay ")),
        "{tree}"
    );
    assert!(tree.lines().any(|l| l.starts_with("plexus-rpc ")), "{tree}");
    let sqlite: Vec<_> = tree.lines().filter(|l| l.contains("sqlite")).collect();
    assert!(sqlite.is_empty(), "{sqlite:?}");
}
