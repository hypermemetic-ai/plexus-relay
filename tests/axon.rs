//! Exercise the public service with mutually authenticated Axon processes.
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use plexus::tls::Identity;
use serde_json::{Value, json};
use simple_relay::store::{Direction, RelayStore};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::time::timeout;

fn axon() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        if let Some(bin) = std::env::var_os("AXON_BIN") {
            return PathBuf::from(bin);
        }
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let ok = std::process::Command::new(env!("CARGO"))
            .current_dir(root)
            .args([
                "build",
                "--locked",
                "--manifest-path",
                "../../LLINK-9-work/axon/Cargo.toml",
                "--bin",
                "axon",
                "--target-dir",
                "target/axon-build",
            ])
            .status()
            .unwrap();
        assert!(ok.success(), "building Axon from the LLINK-9 checkout");
        root.join("target/axon-build/debug/axon")
    })
}

fn random_bytes(size: usize) -> Vec<u8> {
    let mut bytes = vec![0; size];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut bytes)
        .unwrap();
    bytes
}

struct Key {
    file: PathBuf,
    pin: String,
}

impl Key {
    fn new(dir: &Path, name: &str) -> Self {
        let file = dir.join(name);
        fs::write(&file, random_bytes(32)).unwrap();
        let pin = Identity::from_key_file(&file)
            .unwrap()
            .principal()
            .to_owned();
        Self { file, pin }
    }
}

struct Fixture {
    dir: TempDir,
    service: Key,
    alice: Key,
    bob: Key,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        Self {
            service: Key::new(dir.path(), "relay.key"),
            alice: Key::new(dir.path(), "alice.key"),
            bob: Key::new(dir.path(), "bob.key"),
            dir,
        }
    }

    async fn start(&self) -> (Child, String) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_simple-relay"))
            .args(["--wss", "127.0.0.1:0", "--key-file"])
            .arg(&self.service.file)
            .args(["--allow-key", &self.alice.pin, "--allow-key", &self.bob.pin])
            .arg("--data")
            .arg(self.dir.path().join("data"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let url = timeout(Duration::from_secs(10), lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .expect("the service must start and print its WSS URL");
        assert!(url.starts_with("wss://"), "{url}");
        (child, url)
    }

    fn command(&self, url: &str, key: &Key, args: &[&str]) -> Command {
        let mut cmd = Command::new(axon());
        cmd.args(["-j", "--key-file"])
            .arg(&key.file)
            .args(["--server-key", &self.service.pin, url, "simple_relay"])
            .args(args)
            .env("XDG_CACHE_HOME", self.dir.path())
            .stdin(Stdio::null())
            .kill_on_drop(true);
        cmd
    }

    async fn call(&self, url: &str, key: &Key, args: &[&str], status: i32) -> Value {
        let output = timeout(
            Duration::from_secs(10),
            self.command(url, key, args).output(),
        )
        .await
        .expect("Axon must finish each unary call")
        .unwrap();
        assert_eq!(
            output.status.code(),
            Some(status),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if status == 0 {
            serde_json::from_slice(&output.stdout).unwrap()
        } else {
            assert!(output.stdout.is_empty());
            serde_json::from_slice(&output.stderr).unwrap()
        }
    }

    async fn seed_outbox(&self, count: u64) {
        let seed = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "axon_reads_the_same_outbox_after_a_process_restart",
            ])
            .current_dir(self.dir.path())
            .env("RELAY_TEST_SEED_OUTBOX", count.to_string())
            .env("PLEXUS_DATA", self.dir.path().join("data"))
            .output()
            .await
            .unwrap();
        assert!(
            seed.status.success(),
            "{}{}",
            String::from_utf8_lossy(&seed.stdout),
            String::from_utf8_lossy(&seed.stderr)
        );
    }

    async fn accept(&self, url: &str, who: &Key, destination: &str) {
        let pin = Identity::generate().unwrap();
        let answer = self
            .call(
                url,
                who,
                &["accept", "--name", destination, "--key", pin.principal()],
                0,
            )
            .await;
        assert_eq!(
            answer,
            json!({"user": who.pin, "destination": destination, "connected":false})
        );
    }
}

#[tokio::test]
async fn axon_reads_the_same_outbox_after_a_process_restart() {
    // Seed this storage/readback fixture in its own process so PLEXUS_DATA stays local to it.
    if let Ok(count) = std::env::var("RELAY_TEST_SEED_OUTBOX") {
        let owner = Identity::from_key_file("alice.key").unwrap();
        let store = RelayStore::open();
        let id = store.resolve(owner.principal(), "laptop").unwrap();
        for n in 1..=count.parse::<u64>().unwrap() {
            let bytes = fs::read(format!("message-{n}")).unwrap();
            assert_eq!(store.append(id, Direction::Outbox, &bytes).unwrap(), n);
        }
        return;
    }

    let f = Fixture::new();
    let (mut process, url) = f.start().await;
    f.accept(&url, &f.alice, "laptop").await;
    let mut expected = Vec::new();
    for (i, size) in [16, 1024, 3333].into_iter().enumerate() {
        let bytes = random_bytes(size);
        fs::write(f.dir.path().join(format!("message-{}", i + 1)), &bytes).unwrap();
        expected.push(bytes);
    }
    f.seed_outbox(3).await;
    let outbox = format!("outbox[user={},destination=laptop]", f.alice.pin);
    let read = [&*outbox, "read", "--after", "0", "--limit", "3"];
    let before = f.call(&url, &f.alice, &read, 0).await;
    process.kill().await.unwrap();
    let (_restarted, url) = f.start().await;
    let after = f.call(&url, &f.alice, &read, 0).await;
    assert_eq!(after, before);
    let rows = after["items"].as_array().unwrap();
    assert_eq!(rows.len(), expected.len());
    for (i, (row, bytes)) in rows.iter().zip(expected).enumerate() {
        assert_eq!(row["offset"], i + 1);
        assert!(row["at"].as_u64().is_some());
        assert_eq!(
            STANDARD.decode(row["sealed"].as_str().unwrap()).unwrap(),
            bytes
        );
    }
    let page = f
        .call(
            &url,
            &f.alice,
            &[&outbox, "read", "--after", "1", "--limit", "1"],
            0,
        )
        .await;
    assert_eq!(page["items"], json!([rows[1]]));
    assert_eq!(page["next"], 2);
    let mut watch = f
        .command(&url, &f.alice, &[&outbox, "watch", "--after", "2"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(watch.stdout.take().unwrap()).lines();
    timeout(Duration::from_secs(10), async {
        let line = lines
            .next_line()
            .await
            .unwrap()
            .expect("replayed third message");
        assert_eq!(serde_json::from_str::<Value>(&line).unwrap(), rows[2]);
        let fresh = random_bytes(77);
        fs::write(f.dir.path().join("message-4"), &fresh).unwrap();
        f.seed_outbox(4).await;
        let line = lines
            .next_line()
            .await
            .unwrap()
            .expect("live fourth message");
        let entry: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(entry["offset"], 4);
        assert_eq!(
            STANDARD.decode(entry["sealed"].as_str().unwrap()).unwrap(),
            fresh
        );
        let stopped = Command::new("kill")
            .args(["-INT", &watch.id().unwrap().to_string()])
            .status()
            .await
            .unwrap();
        assert!(stopped.success());
        assert_eq!(watch.wait().await.unwrap().code(), Some(130));
    })
    .await
    .expect("Axon must receive a new commit on the open watch and cancel");
    println!("First entry read by Axon after restart\n{}", rows[0]);
}

#[tokio::test]
async fn axon_hides_foreign_destinations_in_the_child_list_and_search() {
    let f = Fixture::new();
    let (_process, url) = f.start().await;
    f.accept(&url, &f.bob, "private").await;
    let private = format!("outbox[user={},destination=private]", f.bob.pin);
    let missing = format!("outbox[user={},destination=missing]", f.bob.pin);
    let on_my_account = format!("outbox[user={},destination=private]", f.alice.pin);
    let foreign = f
        .call(
            &url,
            &f.alice,
            &[&private, "read", "--after", "0", "--limit", "1"],
            1,
        )
        .await;
    assert_eq!(foreign["code"], "no-such-destination");
    for path in [missing, on_my_account] {
        assert_eq!(
            f.call(
                &url,
                &f.alice,
                &[&path, "read", "--after", "0", "--limit", "1"],
                1
            )
            .await,
            foreign
        );
    }

    f.accept(&url, &f.alice, "laptop").await;
    f.accept(&url, &f.alice, "phone").await;
    for method in ["destinations", "find"] {
        let first = f.call(&url, &f.alice, &[method, "--limit", "1"], 0).await;
        assert_eq!(
            first["items"],
            json!([{"user": f.alice.pin, "destination":"laptop","connected":false}])
        );
        let cursor = first["next"].as_str().unwrap();
        let second = f
            .call(
                &url,
                &f.alice,
                &[method, "--limit", "1", "--after", cursor],
                0,
            )
            .await;
        assert_eq!(
            second,
            json!({"items":[{"user": f.alice.pin, "destination":"phone","connected":false}]})
        );
    }
    let bob_page = f
        .call(&url, &f.bob, &["destinations", "--limit", "10"], 0)
        .await;
    assert_eq!(
        bob_page,
        json!({"items":[{"user": f.bob.pin, "destination":"private","connected":false}]})
    );
    for destination in ["private", "missing"] {
        for filters in [
            vec!["--destination", destination],
            vec!["--user", &f.bob.pin, "--destination", destination],
        ] {
            let mut args = vec!["find", "--limit", "10"];
            args.extend(filters);
            assert_eq!(f.call(&url, &f.alice, &args, 0).await, json!({"items":[]}));
        }
    }
    let bob_filter = f
        .call(
            &url,
            &f.alice,
            &["find", "--user", &f.bob.pin, "--limit", "10"],
            0,
        )
        .await;
    assert_eq!(bob_filter, json!({"items":[]}));
    let own = f
        .call(
            &url,
            &f.alice,
            &[
                "find",
                "--user",
                &f.alice.pin,
                "--destination",
                "phone",
                "--limit",
                "10",
            ],
            0,
        )
        .await;
    assert_eq!(
        own,
        json!({"items":[{"user":f.alice.pin,"destination":"phone","connected":false}]})
    );
}

#[tokio::test]
async fn axon_resends_after_a_restart_and_gets_the_first_inbox_offset() {
    let f = Fixture::new();
    let (mut process, url) = f.start().await;
    f.accept(&url, &f.alice, "laptop").await;
    let input = f.dir.path().join("outgoing.bin");
    let bytes = random_bytes(2048);
    fs::write(&input, &bytes).unwrap();
    let file = format!("@{}", input.display());
    let send = ["send", "--destination", "laptop", "--sealed", &file];
    assert_eq!(f.call(&url, &f.alice, &send, 0).await, 1);
    process.kill().await.unwrap();

    let (_process, url) = f.start().await;
    assert_eq!(f.call(&url, &f.alice, &send, 0).await, 1);
    // A fresh message advances only once from the acknowledged offset.
    fs::write(&input, &bytes[..1024]).unwrap();
    assert_eq!(f.call(&url, &f.alice, &send, 0).await, 2);
}
