//! Check the contract and its behavior through the same Plexus handlers used by Axon.
use crate::{
    simple_relay::{self as relay, SimpleRelay},
    store::{Direction, MESSAGE_BYTES, RETENTION_BYTES, RelayStore, test_store},
};
use futures::StreamExt;
use plexus::{Caller, Connection, Server};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::time::timeout;

const CHILD: &str = "simple_relay.outbox[user=alice,destination=laptop]";

fn service() -> (Option<tempfile::TempDir>, RelayStore, Arc<Server>) {
    let (dir, db) = test_store();
    let mut server = Server::new();
    relay::serve(SimpleRelay::new(db.clone()), &mut server, "simple_relay");
    server.authorize_grants(|_, _, roles| roles.contains(&"person"));
    (dir, db, Arc::new(server))
}

fn connect(server: Arc<Server>, user: Option<&str>) -> Connection {
    let (near, far) = plexus::pair();
    match user {
        Some(name) => tokio::spawn(server.serve_as(far, Caller::new(name))),
        None => tokio::spawn(server.serve(far)),
    };
    let (conn, driver) = Connection::new(near, None);
    tokio::spawn(driver);
    conn
}

async fn call(conn: &Connection, path: &str, args: Value) -> Value {
    let answer = conn.call(path, args).await.unwrap();
    serde_json::from_str(answer.get()).unwrap()
}

// Include the full wire parameter and answer types. The admission's public TLS
// principal is the sole key argument in the sketch.
fn signatures(ir: &Value) -> Vec<Value> {
    ir["methods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            assert_eq!(m["caller"], "required");
            assert!(m.get("input").is_none());
            let params = m["params"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| json!([p["name"], p["type"]]))
                .collect::<Vec<_>>();
            json!([m["name"], params, m["returns"], m["stream"]])
        })
        .collect()
}

#[tokio::test]
async fn served_ir_pins_the_surface_and_opaque_byte_types() {
    let (_dir, db, server) = service();
    db.accept("alice", "laptop", "test pin").unwrap();
    let c = connect(server, Some("alice"));
    let tree = c.call("_tree", ()).await.unwrap();
    let places: Vec<plexus::Place> = serde_json::from_str(tree.get()).unwrap();
    assert_eq!(
        places.iter().map(|p| p.place.as_str()).collect::<Vec<_>>(),
        ["simple_relay", "simple_relay.outbox"]
    );
    let root = call(&c, "simple_relay._ir", json!({})).await;
    assert_eq!(root["activation"], "simple-relay");
    let keys = json!([{"name":"user","type":"user-id"},{"name":"destination","type":"string"}]);
    assert_eq!(
        root["children"],
        json!([{
            "name":"outbox", "activation":"outbox", "keys":keys,
            "list":{"method":"destinations","page":"destination-page"},
            "search":{"method":"find","page":"destination-page"}, "fails":"relay-error"
        }])
    );
    assert_eq!(
        signatures(&root),
        [
            json!([
                "accept",
                [["name", "string"], ["key", "string"]],
                "destination",
                null
            ]),
            json!(["forget", [["name", "string"]], null, null]),
            json!([
                "send",
                [["destination", "string"], ["sealed", "bytes"]],
                "u64",
                null
            ]),
            json!(["destinations",[["after",{"option":"string"}],["limit","u32"]],"destination-page",null]),
            json!(["find",[["user",{"option":"user-id"}],["destination",{"option":"string"}],
                       ["after",{"option":"string"}],["limit","u32"]],"destination-page",null]),
        ]
    );
    let record = |ir: &Value, name: &str| {
        ir["types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == name)
            .unwrap()["record"]
            .clone()
    };
    assert_eq!(
        record(&root, "destination"),
        json!([
            {"name":"user","type":"user-id"}, {"name":"destination","type":"string"},
            {"name":"connected","type":"bool"}, {"name":"last-gap","type":{"option":"inbox-gap"}}
        ])
    );
    assert_eq!(
        record(&root, "inbox-gap"),
        json!([
            {"name":"after","type":"u64"}, {"name":"first","type":"u64"}
        ])
    );
    assert_eq!(
        record(&root, "destination-page"),
        json!([
            {"name":"items","type":{"list":"destination"}},{"name":"next","type":{"option":"string"}}
        ])
    );

    let child = call(&c, &format!("{CHILD}._ir"), json!({})).await;
    assert_eq!(child["activation"], "outbox");
    assert!(child.get("children").is_none());
    assert_eq!(
        signatures(&child),
        [
            json!(["tail", [], "u64", null]),
            json!([
                "read",
                [["after", "u64"], ["limit", "u16"]],
                "entry-page",
                null
            ]),
            json!(["watch", [["after", "u64"]], null, "entry"]),
        ]
    );
    assert_eq!(
        record(&child, "entry-page"),
        json!([
            {"name":"items","type":{"list":"entry"}},{"name":"next","type":{"option":"u64"}}
        ])
    );
    assert_eq!(
        record(&child, "entry"),
        json!([
            {"name":"offset","type":"u64"},{"name":"at","type":"u64"},{"name":"sealed","type":"bytes"}
        ])
    );
}

#[tokio::test]
async fn offline_watch_replays_then_follows_and_ends_when_forgotten() {
    let (_dir, db, server) = service();
    let c = connect(server, Some("alice"));
    db.accept("alice", "laptop", "pin").unwrap();
    let id = db.resolve("alice", "laptop").unwrap();
    db.append(id, Direction::Outbox, &[0, 255]).unwrap();
    let mut items = c
        .stream(&format!("{CHILD}.watch"), json!({"after":0}))
        .unwrap();
    for (offset, sealed) in [(1, "AP8="), (2, "AQI=")] {
        let item = timeout(Duration::from_secs(5), items.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let entry: Value = serde_json::from_str(item.get()).unwrap();
        assert_eq!(entry["offset"], offset);
        assert_eq!(entry["sealed"], sealed);
        if offset == 1 {
            db.append(id, Direction::Inbox, b"other direction").unwrap();
            db.append(id, Direction::Outbox, &[1, 2]).unwrap();
        }
    }
    db.forget("alice", "laptop").unwrap();
    db.accept("alice", "laptop", "pin").unwrap();
    let new = db.resolve("alice", "laptop").unwrap();
    db.append(new, Direction::Outbox, b"new admission").unwrap();
    assert!(
        timeout(Duration::from_secs(5), items.next())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn read_and_watch_report_the_first_retained_offset() {
    let (_dir, db, server) = service();
    let c = connect(server, Some("alice"));
    db.accept("alice", "laptop", "pin").unwrap();
    let id = db.resolve("alice", "laptop").unwrap();
    // Hold the opened stream without giving it credit until retention advances.
    let relay = SimpleRelay::new(db.clone());
    let alice = Caller::new("alice");
    let outbox = relay
        .outbox(alice.clone(), "alice".into(), "laptop".into())
        .unwrap();
    let mut slow = std::pin::pin!(outbox.watch(alice, 0).unwrap());
    for n in 0..RETENTION_BYTES as usize / MESSAGE_BYTES {
        db.append(id, Direction::Outbox, &vec![n as u8; MESSAGE_BYTES])
            .unwrap();
    }
    db.append(id, Direction::Outbox, &[255]).unwrap();
    assert_eq!(slow.next().await.unwrap().offset, 2);
    let read = format!("{CHILD}.read");
    let err = c
        .call(&read, json!({"after":0,"limit":1}))
        .await
        .unwrap_err();
    let mut watch = c
        .stream(&format!("{CHILD}.watch"), json!({"after":0}))
        .unwrap();
    let stream_error = timeout(Duration::from_secs(5), watch.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    for error in [err, stream_error] {
        assert_eq!(error.code(), Some("gap"));
        let data: Value = serde_json::from_str(error.data().unwrap()).unwrap();
        assert_eq!(data, json!({"first":2}));
    }
    let recovered = call(&c, &read, json!({"after":1,"limit":1})).await;
    assert_eq!(recovered["items"][0]["offset"], 2);
    assert_eq!(recovered["next"], 2);
}

#[tokio::test]
async fn an_admission_requires_identity_and_an_addressable_name_and_pin() {
    let (_dir, _db, server) = service();
    let anon = connect(server.clone(), None);
    let alice = connect(server, Some("alice"));
    let pin = format!("key:{}", "a1".repeat(32));
    let path = "simple_relay.accept";
    let good = json!({"name":"laptop","key":pin});
    assert_eq!(
        anon.call(path, &good).await.unwrap_err().code(),
        Some("unauthenticated")
    );
    for bad in [
        json!({"name":"","key":pin}),
        json!({"name":"laptop","key":"wrong"}),
    ] {
        assert_eq!(
            alice.call(path, bad).await.unwrap_err().code(),
            Some("invalid-admission")
        );
    }
    call(&alice, path, good).await;
    assert_eq!(
        anon.call(&format!("{CHILD}.read"), json!({"after":0,"limit":1}))
            .await
            .unwrap_err()
            .code(),
        Some("unauthenticated")
    );
}

#[tokio::test]
async fn send_keeps_one_mib_and_refuses_the_extra_byte() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let (_dir, db, server) = service();
    db.accept("alice", "laptop", "pin").unwrap();
    let c = connect(server, Some("alice"));
    let send = |bytes: &[u8]| json!({"destination":"laptop","sealed":STANDARD.encode(bytes)});
    let mut bytes = vec![0xff; MESSAGE_BYTES];
    let method = "simple_relay.send";
    assert_eq!(call(&c, method, send(&bytes)).await, 1);
    bytes.push(0);
    assert_eq!(
        c.call(method, send(&bytes)).await.unwrap_err().code(),
        Some("too-large")
    );
    assert_eq!(call(&c, method, send(&[])).await, 2);
    let id = db.resolve("alice", "laptop").unwrap();
    let (entries, next) = db.read(id, Direction::Inbox, 0, 3).unwrap();
    assert_eq!(next, None);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].sealed, bytes[..MESSAGE_BYTES]);
    assert!(entries[1].sealed.is_empty());
}
