//! Exercise the production public service, private door, and local relay over pinned WSS.
#[path = "support/paired.rs"]
mod paired;
use base64::{Engine, engine::general_purpose::STANDARD};
use futures::future::LocalBoxFuture;
use paired::Paired;
use plexus::tls::{Dial, Identity};
use plexus::{Caller, Connection, PeerInterface, Server, peer};
use plexus_locus::Locus;
use rusqlite::Connection as Sql;
use serde_json::{Value, json};
use simple_relay::door::{IDLE_PROBE, RPC_TIMEOUT, door_interface, relay_door::RelayDoor};
use simple_relay::simple_inbox::{self, InboxError, LocalInbox, SimpleInbox};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::time::{sleep, timeout};

const RELAY: u8 = 255;
const ALICE: u8 = 201;
const BOB: u8 = 202;
const LAPTOP: u8 = 1;
const NAME: &str = "laptop";
const WAIT: Duration = Duration::from_secs(15);

fn key(seed: u8) -> Identity {
    Identity::from_seed([seed; 32]).unwrap()
}

fn service_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        if let Some(bin) = std::env::var_os("SIMPLE_RELAY_BIN") {
            return bin.into();
        }
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let status = std::process::Command::new(env!("CARGO"))
            .current_dir(root)
            .args([
                "build",
                "--locked",
                "--target-dir",
                "target",
                "--bin",
                "simple-relay",
            ])
            .status()
            .unwrap();
        assert!(status.success());
        root.join("target/debug/simple-relay")
    })
}

struct Fixture {
    dir: TempDir,
    door: OnceLock<SocketAddr>,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        for (name, seed) in [("relay.key", RELAY), ("local.key", LAPTOP)] {
            std::fs::write(dir.path().join(name), [seed; 32]).unwrap();
        }
        Self {
            dir,
            door: OnceLock::new(),
        }
    }

    fn door_url(&self) -> String {
        format!("wss://{}/", self.door.get().unwrap())
    }

    async fn start(&self, users: &[u8]) -> (Child, String) {
        let mut cmd = Command::new(service_bin());
        cmd.arg("--data")
            .arg(self.dir.path().join("relay"))
            .args(["--wss", "127.0.0.1:0", "--key-file"])
            .arg(self.dir.path().join("relay.key"))
            .env(
                "SIMPLE_RELAY_DOOR",
                self.door
                    .get()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "127.0.0.1:0".into()),
            )
            .kill_on_drop(true)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for user in users {
            cmd.args(["--allow-key", key(*user).principal()]);
        }
        let mut child = cmd.spawn().unwrap();
        let mut errors = BufReader::new(child.stderr.take().unwrap()).lines();
        let bound = timeout(WAIT, async {
            while let Some(line) = errors.next_line().await.unwrap() {
                if let Some(addr) = line
                    .strip_prefix("local relay door wss://")
                    .and_then(|s| s.strip_suffix('/'))
                {
                    return addr.parse::<SocketAddr>().unwrap();
                }
                eprintln!("{line}");
            }
            panic!("relay exited before binding its peer listener");
        })
        .await
        .expect("door WSS URL");
        assert_eq!(*self.door.get_or_init(|| bound), bound);
        tokio::spawn(async move {
            while let Ok(Some(line)) = errors.next_line().await {
                eprintln!("{line}");
            }
        });
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let url = timeout(WAIT, lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .expect("public WSS URL");
        assert!(url.starts_with("wss://"), "{url}");
        (child, url)
    }

    fn local_dir(&self, seed: u8) -> PathBuf {
        self.dir.path().join(format!("local-{seed}"))
    }

    fn local(&self, user: u8, seed: u8, name: &str) -> Locus {
        Locus::open(
            &self.local_dir(seed),
            &key(seed),
            key(RELAY).principal(),
            key(user).principal(),
            name,
        )
        .unwrap()
    }

    fn local_process(&self) -> Child {
        Command::new(env!("CARGO_BIN_EXE_local-relay"))
            .arg("--data")
            .arg(self.local_dir(LAPTOP))
            .arg("--key-file")
            .arg(self.dir.path().join("local.key"))
            .args([
                "--server-key",
                key(RELAY).principal(),
                "--user",
                key(ALICE).principal(),
                "--destination",
                NAME,
                "--url",
                &self.door_url(),
            ])
            .kill_on_drop(true)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn paired(&self, seed: u8) -> Paired {
        let db = Sql::open(self.dir.path().join("relay/relay.db")).unwrap();
        let id = db
            .query_row(
                "SELECT id FROM admissions WHERE public_key=?1",
                [key(seed).principal()],
                |r| r.get(0),
            )
            .unwrap();
        Paired::new(&self.local_dir(seed), NAME, key(seed).principal(), id)
    }

    /// The last inbox offset the machine kept: its group's cursor.
    fn kept(&self, seed: u8) -> u64 {
        paired::position(&self.local_dir(seed))
    }
}

async fn person(url: &str, seed: u8) -> Connection {
    let (channel, _) = Dial::new(&key(seed), key(RELAY).principal())
        .unwrap()
        .connect(url)
        .await
        .unwrap();
    let (conn, driver) = Connection::new(channel, None);
    tokio::spawn(driver);
    conn
}

async fn call(c: &Connection, path: &str, args: Value) -> Value {
    let answer = timeout(WAIT, c.call(path, args)).await.unwrap().unwrap();
    serde_json::from_str(answer.get()).unwrap()
}

async fn accept(c: &Connection, name: &str, seed: u8) {
    call(
        c,
        "simple_relay.accept",
        json!({"name":name,"key":key(seed).principal()}),
    )
    .await;
}

async fn send(c: &Connection, data: &[u8]) -> u64 {
    call(
        c,
        "simple_relay.send",
        json!({"destination":NAME,"sealed":STANDARD.encode(data)}),
    )
    .await
    .as_u64()
    .unwrap()
}

async fn destination(c: &Connection) -> Value {
    call(c, "simple_relay.destinations", json!({"limit":1})).await["items"][0].clone()
}

async fn connected(c: &Connection, expected: bool) {
    timeout(WAIT, async {
        while destination(c).await["connected"] != expected {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("destination status");
}

async fn outbox(c: &Connection, user: u8, name: &str) -> Vec<(u64, Vec<u8>)> {
    let path = format!(
        "simple_relay.outbox[user={},destination={name}].read",
        key(user).principal()
    );
    call(c, &path, json!({"after":0,"limit":100})).await["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["offset"].as_u64().unwrap(),
                STANDARD.decode(row["sealed"].as_str().unwrap()).unwrap(),
            )
        })
        .collect()
}

async fn await_echo(c: &Connection, user: u8, count: usize) -> Vec<(u64, Vec<u8>)> {
    timeout(WAIT, async {
        loop {
            let rows = outbox(c, user, NAME).await;
            if rows.len() >= count {
                return rows;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("outbox echo")
}

fn signal(child: &Child, signal: &str) {
    assert!(
        std::process::Command::new("kill")
            .args([signal, &child.id().unwrap().to_string()])
            .status()
            .unwrap()
            .success()
    );
}

async fn offer(
    f: &Fixture,
    server: Server,
) -> std::io::Result<(Connection, tokio::task::JoinHandle<std::io::Result<()>>)> {
    let (channel, pin) = Dial::new(&key(LAPTOP), key(RELAY).principal())?
        .connect(&f.door_url())
        .await?;
    let (conn, driver) = peer::connect(
        channel,
        peer::Side::Dial,
        Caller::new(pin),
        Arc::new(server),
        &door_interface(key(ALICE).principal(), NAME),
    )
    .await?;
    Ok((conn, tokio::spawn(driver)))
}

/// Same activation name, different deliver parameter.
mod incompatible {
    #[plexus::activation]
    pub mod simple_inbox {
        use plexus::{Bytes, Caller};
        pub struct SimpleInbox;
        pub enum InboxError {
            Forbidden,
            UnexpectedOffset,
            CouldNotKeep,
        }
        impl SimpleInbox {
            pub fn position(&self, caller: &Caller, admission: u64) -> Result<u64, InboxError> {
                let _ = (caller, admission);
                Ok(0)
            }
            pub fn gap(&self, caller: &Caller, first: u64) -> Result<u64, InboxError> {
                let _ = caller;
                Ok(first.saturating_sub(1))
            }
            pub fn deliver(
                &self,
                caller: &Caller,
                offset: String,
                sealed: Bytes,
            ) -> Result<u64, InboxError> {
                let _ = (caller, sealed);
                offset.parse().map_err(|_| InboxError::UnexpectedOffset)
            }
        }
    }
}

#[tokio::test]
async fn unknown_key_is_refused_before_the_peer_offer() {
    let f = Fixture::new();
    let (_service, url) = f.start(&[ALICE]).await;
    let alice = person(&url, ALICE).await;
    accept(&alice, NAME, LAPTOP).await;
    let unknown = Dial::new(&key(77), key(RELAY).principal()).unwrap();
    assert!(
        timeout(WAIT, unknown.connect(&f.door_url()))
            .await
            .unwrap()
            .is_err()
    );
    // A proved, accepted key gets through the same TLS listener.
    let known = Dial::new(&key(LAPTOP), key(RELAY).principal()).unwrap();
    assert!(known.connect(&f.door_url()).await.is_ok());
}

#[tokio::test]
async fn different_deliver_signature_is_refused_before_post() {
    let f = Fixture::new();
    let (_service, url) = f.start(&[ALICE]).await;
    let alice = person(&url, ALICE).await;
    accept(&alice, NAME, LAPTOP).await;
    let mut server = Server::new();
    incompatible::simple_inbox::serve(
        incompatible::simple_inbox::SimpleInbox,
        &mut server,
        SimpleInbox::NAMESPACE,
    );
    let (conn, driver) = offer(&f, server).await.unwrap();
    assert!(RelayDoor::client(conn).post(vec![77]).await.is_err());
    let _ = timeout(WAIT, driver)
        .await
        .expect("refused session was closed")
        .unwrap();
    assert_eq!(destination(&alice).await["connected"], false);
    assert!(outbox(&alice, ALICE, NAME).await.is_empty());
}

#[tokio::test]
async fn offline_entries_arrive_once_in_order_and_echo_on_reconnect() {
    let f = Fixture::new();
    let (_service, url) = f.start(&[ALICE]).await;
    let alice = person(&url, ALICE).await;
    accept(&alice, NAME, LAPTOP).await;
    let mut group = f.paired(LAPTOP);
    let expected = vec![(1, vec![0, 255]), (2, vec![]), (3, vec![33])];
    let sealed: Vec<_> = expected.iter().map(|(n, b)| (*n, group.seal(b))).collect();
    for (offset, bytes) in &sealed {
        assert_eq!(send(&alice, bytes).await, *offset);
    }
    assert_eq!(send(&alice, &sealed[0].1).await, 1);
    // Exercise the age check on one-hour-old entries without sleeping an hour.
    let db = Sql::open(f.dir.path().join("relay/relay.db")).unwrap();
    assert_eq!(
        db.execute("UPDATE entries SET at=at-3600 WHERE direction=0", [])
            .unwrap(),
        3
    );
    assert_eq!(destination(&alice).await["connected"], false);
    let mut local = f.local_process();
    assert_eq!(
        group.read(false, await_echo(&alice, ALICE, 3).await),
        expected
    );
    local.kill().await.unwrap();
    connected(&alice, false).await;
    let _local = f.local_process();
    assert_eq!(send(&alice, &group.seal(&[4])).await, 4);
    let mut all = expected;
    all.push((4, vec![4]));
    assert_eq!(group.read(false, await_echo(&alice, ALICE, 4).await), all);
    assert_eq!(f.kept(LAPTOP), 4);
}

#[tokio::test]
async fn relay_restarts_after_append_and_local_dials_again() {
    let f = Fixture::new();
    let (mut service, url) = f.start(&[ALICE]).await;
    let alice = person(&url, ALICE).await;
    accept(&alice, NAME, LAPTOP).await;
    let mut group = f.paired(LAPTOP);
    let local = f.local_process();
    connected(&alice, true).await;
    signal(&local, "-STOP");
    assert_eq!(send(&alice, &group.seal(&[42])).await, 1);
    assert_eq!(f.kept(LAPTOP), 0);
    service.kill().await.unwrap();
    signal(&local, "-CONT");
    let (_service, url) = f.start(&[ALICE]).await;
    let alice = person(&url, ALICE).await;
    let expected = vec![(1, vec![42])];
    assert_eq!(
        group.read(false, await_echo(&alice, ALICE, 1).await),
        expected
    );
    assert_eq!(f.kept(LAPTOP), 1);
}

#[tokio::test]
async fn silent_session_expires_and_the_same_key_replaces_it() {
    let f = Fixture::new();
    let (_service, url) = f.start(&[ALICE]).await;
    let alice = person(&url, ALICE).await;
    accept(&alice, NAME, LAPTOP).await;
    let mut group = f.paired(LAPTOP);
    let mut local = f.local_process();
    connected(&alice, true).await;
    let eight = group.seal(&[8]);
    assert_eq!(send(&alice, &eight).await, 1);
    assert_eq!(
        group.read(false, await_echo(&alice, ALICE, 1).await),
        [(1, vec![8])]
    );
    signal(&local, "-STOP");
    // Duplicate sends wake the relay without providing a new entry to deliver.
    // They must not defer an idle position probe indefinitely.
    let writer = alice.clone();
    let (stop, mut done) = tokio::sync::oneshot::channel();
    let sending = tokio::spawn(async move {
        let mut sends = 0;
        loop {
            assert_eq!(send(&writer, &eight).await, 1);
            sends += 1;
            tokio::select! {
                _ = &mut done => return sends,
                _ = sleep(Duration::from_millis(100)) => {}
            }
        }
    });
    timeout(
        IDLE_PROBE + RPC_TIMEOUT + Duration::from_millis(200),
        connected(&alice, false),
    )
    .await
    .expect("silent open socket must expire within the probe interval and timeout");
    stop.send(()).unwrap();
    assert!(sending.await.unwrap() > 1);
    // Expiring a silent network session does not evict a local writer.
    // The stopped child still owns its data directory until it is reaped.
    let lock = std::fs::File::open(f.local_dir(LAPTOP).join("lock")).unwrap();
    assert!(matches!(
        lock.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    local.kill().await.unwrap();
    let _replacement = f.local_process();
    connected(&alice, true).await;
    assert_eq!(send(&alice, &group.seal(&[9])).await, 2);
    assert_eq!(
        group.read(false, await_echo(&alice, ALICE, 2).await),
        [(1, vec![8]), (2, vec![9])]
    );
}

#[tokio::test]
async fn retention_gap_is_durable_visible_and_delivery_resumes() {
    let f = Fixture::new();
    let (_service, url) = f.start(&[ALICE]).await;
    let alice = person(&url, ALICE).await;
    accept(&alice, NAME, LAPTOP).await;
    let mut group = f.paired(LAPTOP);
    assert_eq!(send(&alice, &group.seal(&[1])).await, 1);
    assert_eq!(send(&alice, &group.seal(&[2])).await, 2);
    let db = Sql::open(f.dir.path().join("relay/relay.db")).unwrap();
    // Age the first accepted inbox entry; the production retention sweep runs on read.
    assert_eq!(
        db.execute("UPDATE entries SET at=0 WHERE direction=0 AND offset=1", [])
            .unwrap(),
        1
    );
    let mut local = f.local_process();
    assert_eq!(
        group.read(false, await_echo(&alice, ALICE, 1).await),
        [(1, vec![2])]
    );
    local.kill().await.unwrap();
    let output = local.wait_with_output().await.unwrap();
    let notice = String::from_utf8(output.stderr).unwrap();
    assert!(
        notice.contains("offsets 1 through 1") && notice.contains("first available is 2"),
        "{notice}"
    );
    let local_db = Sql::open(f.local_dir(LAPTOP).join("mls.db")).unwrap();
    let (from, first): (i64, i64) = local_db
        .query_row("SELECT missing_from,first FROM gaps", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!((from, first), (1, 2));
    let gap = destination(&alice).await;
    assert_eq!(gap["last-gap"], json!({"after":0,"first":2}));
    let _local = f.local_process();
    assert_eq!(send(&alice, &group.seal(&[3])).await, 3);
    assert_eq!(
        group.read(false, await_echo(&alice, ALICE, 2).await),
        [(1, vec![2]), (2, vec![3])]
    );
    assert_eq!(f.kept(LAPTOP), 3);
}

#[tokio::test]
async fn first_claimant_cannot_receive_the_local_relays_bytes() {
    let f = Fixture::new();
    let (_service, url) = f.start(&[BOB, ALICE]).await;
    let alice = person(&url, ALICE).await;
    let bob = person(&url, BOB).await;
    accept(&bob, NAME, LAPTOP).await;
    assert_eq!(send(&bob, &[0xb0]).await, 1);
    let local = f.local(ALICE, LAPTOP, NAME);
    assert!(
        timeout(WAIT, local.session(&f.door_url()))
            .await
            .unwrap()
            .is_err()
    );
    assert_eq!(destination(&bob).await["connected"], false);
    assert!(outbox(&bob, BOB, NAME).await.is_empty());
    assert_eq!(f.kept(LAPTOP), 0);

    call(&bob, "simple_relay.forget", json!({"name":NAME})).await;
    accept(&alice, "wrong-name", LAPTOP).await;
    assert!(
        timeout(WAIT, local.session(&f.door_url()))
            .await
            .unwrap()
            .is_err()
    );
    assert_eq!(destination(&alice).await["connected"], false);
    call(&alice, "simple_relay.forget", json!({"name":"wrong-name"})).await;
    accept(&alice, NAME, LAPTOP).await;
    let mut group = f.paired(LAPTOP);
    let url = f.door_url();
    let task = tokio::spawn(async move { local.run(&url).await });
    assert_eq!(send(&alice, &group.seal(&[0xa1])).await, 1);
    assert_eq!(
        group.read(false, await_echo(&alice, ALICE, 1).await),
        [(1, vec![0xa1])]
    );
    task.abort();
}

struct Empty;

impl LocalInbox for Empty {
    fn position(&self, _: u64) -> Result<u64, InboxError> {
        Ok(0)
    }
    fn gap(&self, _: u64) -> Result<u64, InboxError> {
        Err(InboxError::UnexpectedOffset)
    }
    fn keep(&self, _: u64, _: plexus::Bytes) -> LocalBoxFuture<'_, Result<u64, InboxError>> {
        Box::pin(async { Err(InboxError::CouldNotKeep) })
    }
}

fn inbox_server(local: impl LocalInbox) -> Server {
    let mut server = Server::new();
    simple_inbox::serve(
        SimpleInbox::new(key(RELAY).principal().into(), local),
        &mut server,
        SimpleInbox::NAMESPACE,
    );
    server
}

#[derive(Debug, PartialEq)]
enum InboxCall {
    Position(u64),
    Deliver(u64),
}

/// A receiver that exposes the interval between a durable keep and its reply.
struct InterruptedInbox {
    spool: PathBuf,
    calls: tokio::sync::mpsc::UnboundedSender<InboxCall>,
    withhold_reply: bool,
}

impl LocalInbox for InterruptedInbox {
    fn position(&self, _: u64) -> Result<u64, InboxError> {
        let after = std::fs::read_dir(&self.spool).unwrap().count() as u64;
        self.calls.send(InboxCall::Position(after)).unwrap();
        Ok(after)
    }

    fn gap(&self, _: u64) -> Result<u64, InboxError> {
        Err(InboxError::UnexpectedOffset)
    }

    fn keep(
        &self,
        offset: u64,
        sealed: plexus::Bytes,
    ) -> LocalBoxFuture<'_, Result<u64, InboxError>> {
        Box::pin(async move {
            use std::io::Write;
            let file = self.spool.join(offset.to_string());
            // create_new also makes a duplicate delivery fail instead of hiding it.
            let mut output = std::fs::File::create_new(file).unwrap();
            output.write_all(&sealed).unwrap();
            output.sync_all().unwrap();
            self.calls.send(InboxCall::Deliver(offset)).unwrap();
            if self.withhold_reply {
                return std::future::pending().await;
            }
            Ok(offset)
        })
    }
}

#[tokio::test]
async fn a_lost_delivery_reply_resumes_from_the_receivers_position() {
    let f = Fixture::new();
    let (_service, url) = f.start(&[ALICE]).await;
    let alice = person(&url, ALICE).await;
    accept(&alice, NAME, LAPTOP).await;
    assert_eq!(send(&alice, &[10]).await, 1);
    assert_eq!(send(&alice, &[20]).await, 2);
    let spool = f.dir.path().join("received");
    std::fs::create_dir(&spool).unwrap();
    for (after, offset) in [(0, 1), (1, 2)] {
        let (calls, mut observed) = tokio::sync::mpsc::unbounded_channel();
        let receiver = InterruptedInbox {
            spool: spool.clone(),
            calls,
            withhold_reply: offset == 1,
        };
        let (_conn, driver) = offer(&f, inbox_server(receiver)).await.unwrap();
        for expected in [InboxCall::Position(after), InboxCall::Deliver(offset)] {
            assert_eq!(
                timeout(WAIT, observed.recv()).await.unwrap().unwrap(),
                expected
            );
        }
        // The first deliver future has kept the bytes and will never return.
        // Tear down the wire, forcing a new position query over a new TLS session.
        driver.abort();
        let _ = driver.await;
        connected(&alice, false).await;
    }
    assert_eq!(std::fs::read(spool.join("1")).unwrap(), [10]);
    assert_eq!(std::fs::read(spool.join("2")).unwrap(), [20]);
}

#[tokio::test]
async fn callback_reaches_only_its_own_outbox_and_expires_on_forget() {
    let f = Fixture::new();
    let (_service, url) = f.start(&[ALICE, BOB]).await;
    let alice = person(&url, ALICE).await;
    let bob = person(&url, BOB).await;
    accept(&alice, NAME, LAPTOP).await;
    accept(&bob, NAME, 2).await;
    let (conn, _driver) = offer(&f, inbox_server(Empty)).await.unwrap();
    connected(&alice, true).await;
    let places = call(&conn, "_tree", json!({})).await;
    let places = places.as_array().unwrap();
    assert_eq!(places.len(), 1);
    assert_eq!(places[0]["place"], RelayDoor::NAMESPACE);
    let ir = call(&conn, &format!("{}._ir", RelayDoor::NAMESPACE), json!({})).await;
    let methods = ir["methods"].as_array().unwrap();
    assert_eq!(methods.len(), 1);
    assert_eq!(methods[0]["name"], "post");
    assert!(
        ir["types"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ty| ty["name"] == methods[0]["fails"])
    );

    let post = RelayDoor::client(conn.clone());
    assert_eq!(post.post(vec![1]).await.unwrap(), 1);
    let read = format!(
        "simple_relay.outbox[user={},destination={NAME}].read",
        key(BOB).principal()
    );
    for (path, args) in [
        (read.as_str(), json!({"after":0,"limit":1})),
        (
            "simple_relay.send",
            json!({"destination":NAME,"sealed":"eA=="}),
        ),
    ] {
        assert_eq!(
            conn.call(path, args).await.unwrap_err().code(),
            Some("not-found")
        );
    }
    assert_eq!(outbox(&alice, ALICE, NAME).await, [(1, vec![1])]);
    assert!(outbox(&bob, BOB, NAME).await.is_empty());
    let (new_session, _driver) = offer(&f, inbox_server(Empty)).await.unwrap();
    let current = RelayDoor::client(new_session);
    assert_eq!(current.post(vec![2]).await.unwrap(), 2);
    assert!(post.post(vec![3]).await.is_err());
    assert_eq!(destination(&alice).await["connected"], true);
    call(&alice, "simple_relay.forget", json!({"name":NAME})).await;
    accept(&bob, "replacement", LAPTOP).await;
    assert!(current.post(vec![3]).await.is_err());
    assert!(outbox(&bob, BOB, "replacement").await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hundred_connected_relays_keep_their_own_logs_outside_the_tree() {
    let f = Fixture::new();
    let users: Vec<u8> = (101..=200).collect();
    let (_service, url) = f.start(&users).await;
    let mut clients = Vec::new();
    let mut tasks = tokio::task::JoinSet::new();
    for (local, user) in (1..=100).zip(users) {
        let c = person(&url, user).await;
        accept(&c, NAME, local).await;
        let mut group = f.paired(local);
        let msg = group.seal(&[local]);
        let relay = f.local(user, local, NAME);
        let door = f.door_url();
        tasks.spawn(async move { relay.run(&door).await });
        clients.push((local, user, c, group, msg));
    }
    for (_, _, c, _, _) in &clients {
        connected(c, true).await;
    }
    let tree = call(&clients[0].2, "_tree", json!({})).await;
    let places = tree
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["place"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(places, ["simple_relay", "simple_relay.outbox"]);
    for (_, _, c, _, msg) in &clients {
        assert_eq!(send(c, msg).await, 1);
    }
    for (local, user, c, group, _) in &clients {
        assert_eq!(
            group.read(false, await_echo(c, *user, 1).await),
            [(1, vec![*local])]
        );
        assert_eq!(f.kept(*local), 1);
        assert_eq!(destination(c).await["connected"], true);
    }
}

/// Import preserves the leaf and watch-only bit. The stand-alone relay has
/// no App2 policy issuer. The old single-layer MLS peer must fail closed
/// both before and after the local owner allows input. The App2 integration
/// tests cover a current authorized paired browser on a private workload.
#[tokio::test(flavor = "multi_thread")]
async fn a_paired_device_keeps_its_identity_but_needs_an_issuer_and_private_session() {
    let f = Fixture::new();
    let (_service, url) = f.start(&[ALICE]).await;
    let alice = person(&url, ALICE).await;
    accept(&alice, NAME, LAPTOP).await;
    let group = f.paired(LAPTOP);
    let device = plexus_mls::principal(&group.device.signature_key());
    {
        let old = Sql::open(f.local_dir(LAPTOP).join("local.db")).unwrap();
        let admission: u64 = old
            .query_row("SELECT admission FROM pairing", [], |r| r.get(0))
            .unwrap();
        old.execute(
            "INSERT INTO device_pin VALUES(?1,?2,?3)",
            rusqlite::params![admission, b"test device", group.device.signature_key()],
        )
        .unwrap();
        old.execute("INSERT INTO device_policy VALUES(?1,1)", [admission])
            .unwrap();
    }
    let folder = f.local_dir(LAPTOP);
    let programs = json!({"programs":{"true":["/usr/bin/true"]}, "folders":[folder]});
    std::fs::write(folder.join("locus.json"), programs.to_string()).unwrap();
    let _local = f.local_process();
    connected(&alice, true).await;

    let member_dir = f.dir.path().join("member");
    let member = plexus_mls::Member::open(
        plexus_mls::State::create(&member_dir, &group.device).unwrap(),
        &url,
        key(RELAY).principal(),
        &key(ALICE),
        NAME,
    )
    .unwrap();
    let link = timeout(WAIT, member.connect()).await.unwrap().unwrap();
    let (conn, driver) = Connection::new(link.channel, Some(plexus_locus::echo::HASH));
    tokio::spawn(driver);
    let rejected = timeout(WAIT, conn.call("echo.say", json!({"text":"again"})))
        .await
        .unwrap();
    assert!(
        rejected.is_err(),
        "an old MLS connection has no signed service grant"
    );

    let relay = |args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_relay"))
            .args(args)
            .arg("--data")
            .arg(f.local_dir(LAPTOP))
            .arg("--key-file")
            .arg(f.dir.path().join("local.key"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    assert_eq!(relay(&["devices"]), format!("{device}\n"));
    // A local edit updates the enrolled leaf, and cannot promote the stale link.
    let watch_only = || {
        Sql::open(folder.join("mls.db"))
            .unwrap()
            .query_row(
                "SELECT watch_only FROM devices WHERE principal=?1",
                [&device],
                |r| r.get::<_, bool>(0),
            )
            .unwrap()
    };
    assert!(watch_only());
    let start = json!({"kind":"true","cwd":folder});
    let refused = timeout(WAIT, conn.call("dispatch.start", start.clone()))
        .await
        .unwrap();
    assert!(refused.is_err());
    relay(&["allow-input", &device]);
    let started = timeout(WAIT, conn.call("dispatch.start", start))
        .await
        .unwrap();
    assert!(!watch_only());
    assert!(
        started.is_err(),
        "the local edit must not authorize a service by itself"
    );
}

/// An imported Axon identity can no longer claim diagnostic privileges
/// merely by reaching a paired computer through the public relay.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires AXON_BIN built with --features mls"]
async fn axon_cannot_inherit_an_echo_grant_after_a_legacy_import() {
    let f = Fixture::new();
    let (_service, url) = f.start(&[ALICE]).await;
    let alice = person(&url, ALICE).await;
    accept(&alice, NAME, LAPTOP).await;
    let file = f.dir.path().join("alice.key");
    std::fs::write(&file, [ALICE; 32]).unwrap();
    let member = plexus_mls::endpoint_from_key_file(b"test device", &file).unwrap();
    let id = Sql::open(f.dir.path().join("relay/relay.db"))
        .unwrap()
        .query_row(
            "SELECT id FROM admissions WHERE public_key=?1",
            [key(LAPTOP).principal()],
            |r| r.get(0),
        )
        .unwrap();
    let group = Paired::with_device(
        &f.local_dir(LAPTOP),
        NAME,
        key(LAPTOP).principal(),
        id,
        member,
    );
    let owner = key(ALICE);
    let hex = owner.principal().strip_prefix("key:").unwrap();
    let state = f.dir.path().join("data/axon/mls").join(hex).join(NAME);
    drop(plexus_mls::State::create(&state, &group.device).unwrap());
    let _local = f.local_process();
    connected(&alice, true).await;
    let port = url.trim_end_matches('/').rsplit(':').next().unwrap();
    let out = timeout(
        WAIT,
        Command::new(std::env::var_os("AXON_BIN").unwrap())
            .env("XDG_DATA_HOME", f.dir.path().join("data"))
            .env("XDG_CACHE_HOME", f.dir.path().join("cache"))
            .args(["-j", "--key-file"])
            .arg(file)
            .args(["--server-key", key(RELAY).principal()])
            .arg(format!("mls://127.0.0.1:{port}/{NAME}"))
            .args(["echo", "say", "--text", "hello"])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!out.status.success());
    assert!(!String::from_utf8_lossy(&out.stdout).contains("hello"));
    let reason = String::from_utf8_lossy(&out.stderr).to_lowercase();
    assert!(
        reason.contains("closed")
            || reason.contains("disconnected")
            || reason.contains("session to laptop ended"),
        "{reason}"
    );
}
