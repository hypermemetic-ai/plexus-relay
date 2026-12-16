use super::*;
use plexus::PeerInterface;
use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};

const ID: &str = "test-only";
const REQUEST: &str = "112233445566778899aabbccddeeff00";
const OTHER: &str = "112233445566778899aabbccddeeff01";
const SENTINEL: &str = "synthetic-authorized-profile-marker";
const TARGET: &str = "different-test-delegation";
fn permit(source: bool) -> Permit {
    let (host, peer, registration, peer_gen) = if source {
        ("Studio", "Builder", "first", "second")
    } else {
        ("Builder", "Studio", "second", "first")
    };
    Permit {
        host: host.into(),
        user: "owner".into(),
        browser: "client".into(),
        group: "lab".into(),
        generation: registration.into(),
        revision: 10,
        operations: ["terminal.read".into(), "terminal.write".into()].into(),
        provider_peers: [(peer.into(), peer_gen.into())].into(),
    }
}
fn enroll(dir: &Path, row: &Value) {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(dir.join(FILE))
        .unwrap()
        .write_all(row.to_string().as_bytes())
        .unwrap();
}
fn issue(store: &Store, permit: Permit) -> Provisioning {
    let s = store.session();
    s.admit(permit, PeerLease::until(std::future::pending()));
    s
}
fn session(dir: &Path, source: bool) -> Provisioning {
    issue(&Store::load(dir).unwrap(), permit(source))
}
struct Pair {
    from: TempDir,
    to: TempDir,
    a: Provisioning,
    b: Provisioning,
}
fn fixtures(method: &str) -> Pair {
    let from = tempdir().unwrap();
    let to = tempdir().unwrap();
    let ap = public_identity(from.path()).unwrap();
    let bp = public_identity(to.path()).unwrap();
    assert_ne!(ap, bp);
    assert_eq!(ap, public_identity(from.path()).unwrap());
    for (source, dir, pin) in [(true, from.path(), bp), (false, to.path(), ap)] {
        let p = permit(source);
        let mut row = json!({"id":ID,"owner":"owner","group":"lab","host":p.host,
            "peer":p.provider_peers.keys().next(),"peer_key":pin,"direction":if source{"source"}else{"target"},
            "provider":"team","profile":"shared","method":method,"scope":"writing","version":1,"duration":1800,
            "program":if source{"author"}else{"writer"},"project":dir.canonicalize().unwrap(),"models":["team/writer"]});
        if source {
            row["credential"] = json!(SENTINEL)
        } else if method == "delegated" {
            row["credential"] = json!(TARGET)
        }
        enroll(dir, &json!([row]));
    }
    let a = session(from.path(), true);
    let b = session(to.path(), false);
    Pair { from, to, a, b }
}
fn query(dir: &Path, source: bool) -> ProviderRequest {
    ProviderRequest {
        kind: if source { "author" } else { "writer" }.into(),
        harness: "codex".into(),
        cwd: dir.canonicalize().unwrap().to_string_lossy().into_owned(),
        model: "team/writer".into(),
        profile: "shared".into(),
        provider: "team".into(),
        access: ProviderAccess::PortableKey,
    }
}
fn absent(bytes: &[u8]) {
    for text in [SENTINEL, TARGET] {
        assert!(
            !bytes.windows(text.len()).any(|w| w == text.as_bytes()),
            "private profile appeared in public data"
        )
    }
}
#[test]
fn authenticated_approval_is_durable_recipient_only_and_replay_safe() {
    let Pair { a, b, to, from } = fixtures("portable_key");
    let req = query(to.path(), false);
    assert!(b.profile(&req).is_err());
    let mut packet = a.issue(ID, REQUEST).unwrap();
    absent(&packet);
    assert!(b.receive(ID, OTHER, &packet).is_err());
    packet[41] ^= 1;
    assert!(b.receive(ID, REQUEST, &packet).is_err());
    packet[41] ^= 1;
    assert!(matches!(
        b.receive(ID, REQUEST, &packet).unwrap().state,
        State::Active
    ));
    assert!(matches!(b.receive(ID, REQUEST, &packet), Err(Conflict)));
    assert!(matches!(a.issue(ID, OTHER), Err(Conflict)));
    assert!(b.issue(ID, OTHER).is_err());
    assert!(a.receive(ID, REQUEST, &packet).is_err());
    absent(&serde_json::to_vec(&b.inspect().unwrap()).unwrap());
    absent(&fs::read(to.path().join("dispatch-provisions.sqlite3")).unwrap());
    let revision = b.profile(&req).unwrap().0;
    assert_ne!(revision, a.profile(&query(from.path(), true)).unwrap().0);
    drop(a);
    drop(b);
    drop(from);
    let b = session(to.path(), false);
    let active = b.inspect().unwrap().remove(0);
    assert_eq!(active.request.as_deref(), Some(REQUEST));
    let (current, key) = b.profile(&req).unwrap();
    assert_eq!(revision, current);
    assert!(key.as_slice() == SENTINEL.as_bytes());
    for mut bad in (0..6).map(|n| {
        let mut q = req.clone();
        match n {
            0 => q.provider = "other".into(),
            1 => q.profile = "another".into(),
            2 => q.model = "other".into(),
            3 => q.kind = "author".into(),
            4 => q.cwd = "/different".into(),
            _ => q.access = ProviderAccess::SignIn,
        }
        q
    }) {
        assert!(b.profile(&bad).is_err());
        bad.access = ProviderAccess::Unsupported;
        assert!(b.profile(&bad).is_err());
    }
    assert!(b.remove(ID, OTHER).is_err());
    assert!(b.remove(ID, REQUEST).unwrap().rotation);
    assert!(b.profile(&req).is_err());
    assert!(b.receive(ID, REQUEST, &packet).is_err());
    drop(b);
    let b = session(to.path(), false);
    assert!(matches!(b.inspect().unwrap()[0].state, State::Withdrawn));
    assert!(b.inspect().unwrap()[0].rotation);
    assert!(b.profile(&req).is_err());
}

#[test]
fn changed_caller_peer_lease_and_group_cannot_reuse_an_approval() {
    let Pair {
        a,
        b,
        to,
        from: _from,
    } = fixtures("portable_key");
    let packet = a.issue(ID, REQUEST).unwrap();
    let store = Store::load(to.path()).unwrap();
    for n in 0..8 {
        let mut p = permit(false);
        match n {
            0 => p.group = "other".into(),
            1 => p.user = "writer".into(),
            2 => p.host = "third".into(),
            3 => p.provider_peers.clear(),
            4 => p.operations.clear(),
            5 => p.generation = "third".into(),
            6 => {
                p.provider_peers
                    .insert("Studio".into(), "replacement".into());
            }
            _ => {
                p.operations.remove("terminal.write");
            }
        }
        let foreign = issue(&store, p);
        assert!(foreign.receive(ID, REQUEST, &packet).is_err());
        assert!(foreign.profile(&query(to.path(), false)).is_err());
        if n < 5 || n == 7 {
            assert!(foreign.inspect().is_err() || foreign.inspect().unwrap().is_empty())
        }
    }
    let expired = store.session();
    expired.admit(permit(false), PeerLease::until(std::future::ready(())));
    assert!(expired.receive(ID, REQUEST, &packet).is_err());
    let mut old = packet.clone();
    old[..8].copy_from_slice(&(clock().unwrap() - 100).to_be_bytes());
    assert!(matches!(b.receive(ID, REQUEST, &old), Err(Expired)));
    assert!(matches!(b.inspect().unwrap()[0].state, State::Available));
    b.receive(ID, REQUEST, &packet).unwrap();
    let mut p = permit(false);
    p.provider_peers
        .insert("Studio".into(), "replacement".into());
    let changed = issue(&store, p);
    assert!(changed.profile(&query(to.path(), false)).is_err());
    assert!(matches!(
        changed.inspect().unwrap()[0].state,
        State::Changed
    ));
    enroll(to.path(), &json!([]));
    assert!(b.profile(&query(to.path(), false)).is_err());
}

#[test]
fn delegated_access_never_moves_the_sources_account() {
    let Pair {
        a,
        b,
        to,
        from: _from,
    } = fixtures("delegated");
    let packet = a.issue(ID, REQUEST).unwrap();
    assert_eq!(packet.len(), 56);
    assert!(matches!(
        b.receive(ID, REQUEST, &packet).unwrap().state,
        State::Active
    ));
    let mut req = query(to.path(), false);
    req.access = ProviderAccess::Delegated;
    assert!(b.profile(&req).unwrap().1.as_slice() == TARGET.as_bytes());
    assert!(!b.remove(ID, REQUEST).unwrap().rotation);
    assert!(b.profile(&req).is_err());
}

#[test]
fn parallel_approvals_do_not_replace_a_local_account_or_overwrite_a_grant() {
    let Pair {
        a,
        b,
        to,
        from: _from,
    } = fixtures("portable_key");
    let results = std::thread::scope(|s| {
        let first = s.spawn(|| a.issue(ID, REQUEST));
        let second = s.spawn(|| a.issue(ID, OTHER));
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    let request = a.inspect().unwrap().remove(0).request.unwrap();
    let packet = results.into_iter().find_map(Result::ok).unwrap();
    b.receive(ID, &request, &packet).unwrap();
    let mut input: Value =
        serde_json::from_slice(&private(&to.path().join(FILE)).unwrap()).unwrap();
    input[0]["credential"] = json!("target-has-an-account");
    enroll(to.path(), &input);
    assert!(Store::load(to.path()).is_err());
    input[0]["credential"] = Value::Null;
    input[0]["version"] = json!(2);
    enroll(to.path(), &input);
    let fresh = session(to.path(), false);
    assert!(fresh.receive(ID, &request, &packet).is_err());
    assert!(matches!(
        fresh.inspect().unwrap()[0].state,
        State::Available
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(to.path().join(FILE), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Store::load(to.path()).is_err());
    }
}

#[tokio::test]
async fn private_rpc_gates_management_separately_from_chat_write() {
    let Pair { to, .. } = fixtures("portable_key");
    for writer in [true, false] {
        let mut p = permit(false);
        if writer {
            p.provider_peers.clear()
        }
        let (client, wire) = plexus::pair();
        let wire = wire.with_private_mls(&p.browser, &p.host, &p.group, "terminal.read", "s");
        let caller = plexus::Caller::new(&p.browser);
        let (_lifetime, closed) = tokio::sync::watch::channel(());
        let server = crate::computer::server(
            p,
            "terminal.read".into(),
            "s".into(),
            PeerLease::until(std::future::pending()),
            Dispatch::default(),
            Store::load(to.path()).unwrap(),
            plexus_desktop::Policy::new(to.path()),
            closed,
            None,
        );
        tokio::spawn(server.serve_as(wire, caller));
        let (reader, drive) = plexus::Connection::new(client, Some(crate::echo::HASH));
        tokio::spawn(drive);
        reader.ready().await.unwrap();
        let access: Value = serde_json::from_str(
            reader
                .call("computer.access", json!({}))
                .await
                .unwrap()
                .get(),
        )
        .unwrap();
        assert_eq!(access["canWrite"], true);
        assert_eq!(access["canProvision"] == true, !writer);
        let answer = reader.call("provisioning.links", json!({})).await;
        if writer {
            assert!(answer.is_err());
            assert!(reader.call("provisioning._hash", json!({})).await.is_err());
        } else {
            let reply = answer.unwrap();
            absent(reply.get().as_bytes());
            assert_eq!(
                serde_json::from_str::<Value>(reply.get()).unwrap()[0]["id"],
                ID
            );
            assert_eq!(
                serde_json::from_str::<Value>(
                    reader
                        .call("provisioning._hash", json!({}))
                        .await
                        .unwrap()
                        .get()
                )
                .unwrap(),
                Provisioning::HASH
            );
        }
    }
}
