//! One first-device invitation and the enrolled owner's credential live with
//! the group, in `mls.db`. A pairing request and the text API reach the
//! daemon as plexus-mls's `Entries`, inside the transaction that keeps their
//! offset: the Welcome, the spent secret, the device's row and the cursor
//! commit together, and the Welcome is posted in order with the rest.
//!
//! A pairing request is `RLP2` (PASSKEY-4): its passkey registration is
//! over `challenge("machine-pair", SHA-256(mls_key) || group || key_package)`
//! and checked by PASSKEY-2's verifier. The earlier `RLP1`, whose challenge
//! was raw, is answered `RLR1 || SHA-256(request)`: the page that sent it
//! is told to load again and pair anew. A join (`RLA1`, `RLJ1`) is
//! [`crate::join`]'s.
use crate::{
    join,
    store::{self, storage},
};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use anyhow::{Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use futures::{Stream, StreamExt};
use hkdf::Hkdf;
use plexus_credentials::passkey::{Enrolled, Policy, Verifier};
use plexus_mls::{
    Entries, Entry, Keep, Machine,
    endpoint::Endpoint,
    rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params},
};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::{
    io,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

const TTL_SECONDS: u64 = 300;
/// The pairing request this build takes.
pub const PREFIX: &[u8] = b"RLP2";
/// The pairing request of the build before (a raw registration challenge).
pub const OLD_PREFIX: &[u8] = b"RLP1";
/// What an `RLP1` request is answered with: load the page again.
pub const RELOAD: &[u8] = b"RLR1";
/// The version a token names, which the page requires.
pub const VERSION: u64 = 2;
/// The passkey purpose a first pairing registers for.
pub const PURPOSE: &str = "machine-pair";
/// The attestation policy the demo host reads, as the earlier verifier did.
const POLICY: &str = "LAYERS_ATTESTATION_POLICY";
/// A running daemon holds the group; an invitation is then written beside it.
const HELD: Duration = Duration::from_millis(100);

fn random() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| anyhow!("system RNG unavailable"))?;
    Ok(bytes)
}

pub(crate) fn aes_key(secret: &[u8], fingerprint: &[u8]) -> [u8; 32] {
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(Some(fingerprint), secret)
        .expand(b"simple-relay/pair/v1", &mut key)
        .expect("32-byte HKDF output");
    key
}

/// The machine's verifier for its own origin: PASSKEY-2's, for the two
/// machine purposes alone, under the demo's attestation policy when
/// `LAYERS_ATTESTATION_POLICY` names one.
pub(crate) fn verifier(origin: &str) -> io::Result<Verifier> {
    let url = url::Url::parse(origin).map_err(|e| io::Error::other(format!("origin: {e}")))?;
    let rp_id = url
        .host_str()
        .ok_or_else(|| io::Error::other("origin: no host"))?;
    let verifier = Verifier::new(rp_id, &[origin], &[PURPOSE, join::PURPOSE])
        .map_err(|e| io::Error::other(format!("passkey verifier: {e}")))?;
    Ok(match std::env::var_os(POLICY) {
        Some(path) if !path.is_empty() => verifier.with_attestation_policy(
            Policy::read(Path::new(&path))
                .map_err(|e| io::Error::other(format!("{POLICY}: {e}")))?,
        ),
        _ => verifier,
    })
}

/// A host requiring attestation must never silently start accepting ordinary
/// credentials because the CLI and daemon inherited different environments.
pub(crate) fn enforce_policy(db: &Connection, hardware: bool) -> io::Result<()> {
    if hardware {
        if db
            .execute("INSERT OR IGNORE INTO hardware_only VALUES(1)", [])
            .map_err(storage)?
            == 1
        {
            db.execute("DELETE FROM pending_pairing", [])
                .map_err(storage)?;
        }
        db.execute("INSERT OR IGNORE INTO local_approval_only VALUES(1)", [])
            .map_err(storage)?;
    } else if db
        .query_row("SELECT EXISTS(SELECT 1 FROM hardware_only)", [], |r| {
            r.get::<_, bool>(0)
        })
        .map_err(storage)?
    {
        return Err(io::Error::other(
            "Restore LAYERS_ATTESTATION_POLICY before enrollment",
        ));
    }
    Ok(())
}

/// The enrolled passkey as `pairing.credential` keeps it: PASSKEY-2's
/// `Enrolled` as JSON, or what an earlier build kept (webauthn-rs-core's
/// `Credential` as JSON).
pub(crate) fn enrolled(kept: &[u8]) -> Option<Enrolled> {
    serde_json::from_slice(kept)
        .ok()
        .or_else(|| Enrolled::from_webauthn_rs_credential(kept).ok())
}

/// The statement a first pairing's registration is over:
/// `SHA-256(machine's MLS key) || group || key_package`. It binds what the
/// earlier raw challenge bound (the fingerprint and the key package), and
/// the group.
pub fn statement(mls_key: &[u8], group: &[u8], key_package: &[u8]) -> Vec<u8> {
    [&Sha256::digest(mls_key)[..], group, key_package].concat()
}

/// The short fingerprint the machine shows when it confirms a first pairing,
/// and the page shows beside it: the first six bytes of
/// `SHA-256("simple-relay/confirm/1" || 0x00 || device_key || credential_id)`,
/// as `xxxx-xxxx-xxxx`.
pub fn fingerprint(device_key: &[u8], credential_id: &[u8]) -> String {
    let digest = Sha256::new()
        .chain_update(b"simple-relay/confirm/1\0")
        .chain_update(device_key)
        .chain_update(credential_id)
        .finalize();
    digest[..6]
        .chunks(2)
        .map(|pair| format!("{:02x}{:02x}", pair[0], pair[1]))
        .collect::<Vec<_>>()
        .join("-")
}

/// Reissuing an unconsumed invitation rotates its secret. Once paired only
/// membership management can change the owner.
pub fn issue(dir: &Path, name: &str, tls_key: &str, origin: &str) -> Result<String> {
    ensure!(
        plexus::ContextKeys::valid_value(name),
        "invalid destination name"
    );
    let verifier = verifier(origin)?;
    // Not running, the daemon holds nothing: the group is opened (or made)
    // here. Running, it holds it, and has already kept its key in `pairing`.
    let held = match store::open(dir, HELD, true) {
        Ok(state) => state,
        Err(e) if e.kind() == io::ErrorKind::TimedOut => None,
        Err(e) => return Err(e.into()),
    };
    issue_for(
        dir,
        name,
        tls_key,
        origin,
        &verifier,
        held.as_ref().map(|s| s.signature_key()),
    )
}

/// The daemon already holds the state lock. Reuse its own public key rather
/// than blocking the runtime trying to acquire that lock a second time.
pub(crate) fn issue_for(
    dir: &Path,
    name: &str,
    tls_key: &str,
    origin: &str,
    verifier: &Verifier,
    machine_key: Option<[u8; 32]>,
) -> Result<String> {
    let mut db = store::connect(dir)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // A running daemon may already have bound this directory to its destination.
    ensure!(
        tx.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM identity WHERE key!=?1 OR destination!=?2)",
            params![tls_key, name],
            |r| r.get::<_, bool>(0)
        )?,
        "local database has a different identity"
    );
    let old = tx
        .query_row(
            "SELECT name,key,credential IS NOT NULL,group_id,mls_key FROM pairing",
            [],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, bool>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                ))
            },
        )
        .optional()?;
    let (group, mls_key) = match old {
        Some((n, k, true, _, _)) if n == name && k == tls_key => {
            anyhow::bail!("destination already has an owner")
        }
        Some((n, k, false, id, key)) if n == name && k == tls_key => (id, key),
        Some(_) => anyhow::bail!("local database has a different identity"),
        None => {
            let key = machine_key.ok_or_else(|| {
                anyhow!("a running local relay holds this directory: stop it to pair it first")
            })?;
            (random()?.to_vec(), key.to_vec())
        }
    };
    enforce_policy(&tx, verifier.requires_attestation())?;
    let fingerprint = Sha256::digest(&mls_key);
    let secret = random()?;
    let expires = store::now() + TTL_SECONDS;
    tx.execute(
        "INSERT INTO pairing(id,name,key,origin,group_id,mls_key,secret,expires)
                VALUES(1,?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(id) DO UPDATE SET
                origin=excluded.origin,secret=excluded.secret,expires=excluded.expires",
        params![
            name,
            tls_key,
            origin,
            group,
            mls_key,
            aes_key(&secret, &fingerprint),
            expires
        ],
    )?;
    // A new invitation replaces a request still waiting to be confirmed.
    tx.execute("DELETE FROM pending_pairing", [])?;
    let token = serde_json::json!({"name":name,"key":tls_key,"mlsKey":B64.encode(&mls_key),
        "fingerprint":B64.encode(fingerprint),"group":B64.encode(group),"secret":B64.encode(secret),
        "origin":origin,"expires":expires,"hardware":verifier.requires_attestation(),
        "pairing":VERSION});
    tx.commit()?;
    Ok(format!(
        "relay1.{}",
        B64.encode(serde_json::to_vec(&token)?)
    ))
}

/// What an `RLP2` request carries, sealed under the invitation's secret.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Registration {
    name: Option<String>,
    identity: String,
    device_key: String,
    key_package: String,
    credential_id: String,
    attestation_object: String,
    #[serde(rename = "clientDataJSON")]
    client_data: String,
}

pub(crate) struct Enrollment {
    pub(crate) name: Option<String>,
    pub(crate) enrolled: Enrolled,
    pub(crate) identity: Vec<u8>,
    pub(crate) signing_key: [u8; 32],
    pub(crate) key_package: Vec<u8>,
}

/// Open the request and check its registration: nothing is changed.
pub(crate) fn enroll(
    host: &Endpoint,
    verifier: &Verifier,
    key: &[u8],
    group: &[u8],
    payload: &[u8],
    proof: Option<&[u8]>,
) -> Result<Enrollment> {
    let (nonce, ciphertext) = payload
        .split_at_checked(12)
        .ok_or_else(|| anyhow!("truncated invitation"))?;
    let plain = Aes256Gcm::new_from_slice(key)?
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: group,
            },
        )
        .map_err(|_| anyhow!("invalid invitation"))?;
    let registration: Registration = serde_json::from_slice(&plain)?;
    let key_package = B64.decode(registration.key_package)?;
    let name = registration.name;
    if let Some(label) = &name {
        ensure!(
            !label.is_empty()
                && label.trim() == label
                && label.chars().count() <= 64
                && !label.chars().any(char::is_control)
                && !label.starts_with("key:")
                && !label.starts_with("mls:"),
            "invalid device name"
        );
    }
    let (purpose, challenge) = match proof {
        Some(base) => (join::PURPOSE, [base, &key_package].concat()),
        None => (
            PURPOSE,
            statement(&host.signature_key(), group, &key_package),
        ),
    };
    let enrolled = verifier.enrol(
        purpose,
        &challenge,
        &B64.decode(registration.attestation_object)?,
        &B64.decode(registration.client_data)?,
    )?;
    ensure!(
        B64.decode(registration.credential_id)? == enrolled.credential_id,
        "the request names another credential than it registered"
    );
    let identity = B64.decode(registration.identity)?;
    let signing_key: [u8; 32] = B64
        .decode(registration.device_key)?
        .try_into()
        .map_err(|_| anyhow!("device key is not 32 bytes"))?;
    Ok(Enrollment {
        name,
        enrolled,
        identity,
        signing_key,
        key_package,
    })
}

/// The daemon's part of the inbox: pairing requests, joins and the text API.
#[derive(Default)]
pub(crate) struct Pairing {
    /// Started `--confirm`: a first pairing waits for a keystroke.
    pub(crate) confirm: Arc<AtomicBool>,
}

impl Entries for Pairing {
    /// A malformed or refused entry changes nothing and passes, so a bad
    /// ciphertext cannot wedge later deliveries. A failed local read or write
    /// keeps nothing, and the entry is delivered again.
    fn entry(&self, keep: &mut Keep<'_>, _offset: u64, entry: Entry<'_>) -> io::Result<()> {
        match entry {
            Entry::Sealed(bytes) => match bytes.get(..4) {
                Some(PREFIX) => pair(keep, &bytes[4..], self.confirm.load(Ordering::SeqCst)),
                Some(OLD_PREFIX) => reload(keep, bytes),
                Some(join::ASK) => join::ask(keep, bytes),
                Some(join::FRESH) => join::fresh(keep, bytes),
                Some(join::JOIN) => join::join(keep, bytes),
                _ => Ok(()),
            },
            // The text API: what a paired device sealed is sealed back to the group.
            Entry::Opened { plaintext, sender } => {
                if device(
                    keep.transaction(),
                    &plexus_mls::principal(&sender.signature_key),
                )? {
                    keep.seal(plaintext)?;
                }
                Ok(())
            }
        }
    }
}

fn device(tx: &Transaction<'_>, principal: &str) -> io::Result<bool> {
    tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM devices WHERE principal=?1)",
        [principal],
        |r| r.get(0),
    )
    .map_err(storage)
}

/// An earlier page's request, while an invitation is open: answered with
/// the reload record, which names the request by its hash.
fn reload(keep: &mut Keep<'_>, request: &[u8]) -> io::Result<()> {
    let open: bool = keep
        .transaction()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pairing WHERE credential IS NULL AND secret IS NOT NULL)",
            [],
            |r| r.get(0),
        )
        .map_err(storage)?;
    if open {
        keep.post(&[RELOAD, &Sha256::digest(request)[..]].concat())?;
    }
    Ok(())
}

fn pair(keep: &mut Keep<'_>, payload: &[u8], confirm: bool) -> io::Result<()> {
    let row = keep
        .transaction()
        .query_row(
            "SELECT secret,group_id,origin,expires FROM pairing",
            [],
            |r| {
                Ok((
                    r.get::<_, Option<Vec<u8>>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, u64>(3)?,
                ))
            },
        )
        .optional()
        .map_err(storage)?;
    let Some((Some(key), group, origin, expires)) = row else {
        return Ok(());
    };
    if store::now() >= expires {
        keep.transaction()
            .execute("UPDATE pairing SET secret=NULL", [])
            .map_err(storage)?;
        return Ok(());
    }
    let verifier = verifier(&origin)?;
    enforce_policy(keep.transaction(), verifier.requires_attestation())?;
    let enrollment = match enroll(keep.endpoint(), &verifier, &key, &group, payload, None) {
        Ok(enrollment) => enrollment,
        Err(e) => {
            eprintln!("local-relay: a pairing request was refused: {e}");
            return Ok(());
        }
    };
    if confirm {
        // Spent, and held for the keystroke at the machine.
        let fingerprint = fingerprint(&enrollment.signing_key, &enrollment.enrolled.credential_id);
        let tx = keep.transaction();
        tx.execute("UPDATE pairing SET secret=NULL", [])
            .map_err(storage)?;
        tx.execute(
            "INSERT OR REPLACE INTO pending_pairing VALUES(1,?1,?2,?3,?4,?5,?6)",
            params![
                enrollment.identity,
                &enrollment.signing_key[..],
                enrollment.key_package,
                serde_json::to_vec(&(&enrollment.enrolled, &enrollment.name))
                    .map_err(io::Error::other)?,
                fingerprint,
                expires
            ],
        )
        .map_err(storage)?;
        return Ok(());
    }
    admit(keep, &group, enrollment)
}

/// The group made with the device, its Welcome queued; the passkey kept.
fn admit(keep: &mut Keep<'_>, group: &[u8], enrollment: Enrollment) -> io::Result<()> {
    if let Err(e) = keep.endpoint().invite_destination(
        group,
        &enrollment.identity,
        &enrollment.signing_key,
        &enrollment.key_package,
    ) {
        eprintln!("local-relay: a pairing request was refused: MLS: {e}");
        return Ok(());
    }
    let tx = keep.transaction();
    save_passkey(tx, &enrollment)?;
    tx.execute(
        "UPDATE pairing SET credential=?1,secret=NULL",
        [serde_json::to_vec(&enrollment.enrolled).map_err(io::Error::other)?],
    )
    .map_err(storage)?;
    tx.execute(
        "INSERT INTO devices(principal,identity,watch_only) VALUES(?1,?2,0)",
        params![
            plexus_mls::principal(&enrollment.signing_key),
            enrollment.identity
        ],
    )
    .map_err(storage)?;
    Ok(())
}

/// A named registration retires the shared passkey join path permanently.
pub(crate) fn save_passkey(tx: &Transaction<'_>, e: &Enrollment) -> io::Result<()> {
    let Some(name) = &e.name else { return Ok(()) };
    tx.execute(
        "INSERT INTO device_passkeys VALUES(?1,?2,?3,?4)",
        params![
            plexus_mls::principal(&e.signing_key),
            name,
            e.enrolled.credential_id,
            serde_json::to_vec(&e.enrolled).map_err(io::Error::other)?
        ],
    )
    .map_err(storage)?;
    tx.execute("INSERT OR IGNORE INTO local_approval_only VALUES(1)", [])
        .map_err(storage)?;
    Ok(())
}

/// The first pairing waiting for a keystroke, by its fingerprint.
pub(crate) fn pending(db: &Connection) -> io::Result<Option<String>> {
    db.query_row(
        "SELECT fingerprint FROM pending_pairing WHERE expires>?1",
        [store::now()],
        |r| r.get(0),
    )
    .optional()
    .map_err(storage)
}

/// The keystroke: the pending pairing shown as `shown` is added when
/// `add`, else dropped (a new invitation is then needed). `false` when
/// nothing was added: refused, expired, or no longer the one shown.
pub(crate) fn decide(keep: &mut Keep<'_>, shown: &str, add: bool) -> io::Result<bool> {
    let tx = keep.transaction();
    let row = tx
        .query_row(
            "SELECT identity,device_key,key_package,credential,fingerprint,expires,
                    (SELECT group_id FROM pairing)
             FROM pending_pairing",
            [],
            |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, [u8; 32]>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, u64>(5)?,
                    r.get::<_, Vec<u8>>(6)?,
                ))
            },
        )
        .optional()
        .map_err(storage)?;
    let Some((identity, signing_key, key_package, credential, fingerprint, expires, group)) = row
    else {
        return Ok(false);
    };
    if fingerprint != shown {
        return Ok(false);
    }
    tx.execute("DELETE FROM pending_pairing", [])
        .map_err(storage)?;
    let pending = serde_json::from_slice::<(Enrolled, Option<String>)>(&credential)
        .ok()
        .or_else(|| enrolled(&credential).map(|e| (e, None)));
    let Some((enrolled, name)) = pending.filter(|_| add && store::now() < expires) else {
        return Ok(false);
    };
    admit(
        keep,
        &group,
        Enrollment {
            name,
            enrolled,
            identity,
            signing_key,
            key_package,
        },
    )?;
    Ok(keep
        .endpoint()
        .members()
        .is_ok_and(|m| m.iter().any(|m| m.signature_key == signing_key)))
}

/// `--confirm`: each first pairing that waits is shown by its fingerprint
/// (`say`), and added only when the next line typed after it is shown is
/// `y`; any other line refuses it. Ends when the lines do.
pub(crate) async fn confirm(
    machine: &Machine,
    db: &Connection,
    mut lines: impl Stream<Item = String> + Unpin,
    mut say: impl FnMut(&str),
) -> io::Result<()> {
    loop {
        let Some(shown) = pending(db)? else {
            // A line typed while nothing waits confirms nothing: it is dropped.
            tokio::select! {
                () = tokio::time::sleep(Duration::from_millis(100)) => {}
                line = lines.next() => if line.is_none() { return Ok(()) },
            }
            continue;
        };
        say(&format!(
            "A device asks to pair with this machine. Its fingerprint, which its page shows too: {shown}\n\
             Type y and Enter to add it; anything else refuses it."
        ));
        let Some(line) = lines.next().await else {
            return Ok(());
        };
        let add = line.trim() == "y";
        let added = machine.state().with(|keep| decide(keep, &shown, add))?;
        say(if added {
            "Added."
        } else {
            "Not added: pair it again with a fresh invitation."
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{inbox, machine, outbox};
    use plexus_mls::rusqlite::Connection;
    use serde_json::Value;

    #[allow(dead_code)]
    mod registration {
        include!("../tests/support/registration.rs");
    }

    fn token(dir: &Path) -> Value {
        token_of(&issue(dir, "work", "test machine", "http://localhost:43117").unwrap())
    }

    fn token_of(text: &str) -> Value {
        serde_json::from_slice(&B64.decode(text.strip_prefix("relay1.").unwrap()).unwrap()).unwrap()
    }

    fn join(device: &mut Endpoint, invite: &Value, welcome: &[u8]) {
        device
            .join_destination(
                &B64.decode(invite["group"].as_str().unwrap()).unwrap(),
                store::HOST,
                &B64.decode(invite["mlsKey"].as_str().unwrap()).unwrap(),
                welcome,
            )
            .unwrap();
    }

    #[tokio::test]
    async fn first_device_is_scoped_to_the_reserved_host_and_refused_after_enrollment() {
        use crate::LocalRelay;
        use plexus::tls::Identity;
        use simple_relay::{
            door::Door,
            store::{Direction, RelayStore},
        };
        use tokio::net::TcpListener;
        use tokio::time::{sleep, timeout};

        let dir = tempfile::tempdir().unwrap();
        let key = Identity::generate().unwrap();
        let pin = key.principal();
        let relay = Identity::generate().unwrap();
        let open =
            || LocalRelay::open(dir.path(), &key, relay.principal(), "alice", "work").unwrap();
        for bad in [
            "http://localhost:9@other.test",
            "http://localhost:9/path",
            "https://name@other.test",
            "http://other.test",
            "https://other.test/path",
        ] {
            assert!(open().with_first_device(bad).is_err());
        }
        assert!(
            open()
                .with_first_device("https://desktop.example.org")
                .is_ok()
        );
        let host = open().with_first_device("http://localhost:43117").unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("wss://{}/", tcp.local_addr().unwrap());
        let store = RelayStore::open();
        store.accept("alice", "work", pin).unwrap();
        let id = store.resolve("alice", "work").unwrap();
        let door = Door::new(store.clone(), relay);
        let listener = tokio::spawn(async move { door.serve(tcp).await });
        let session = tokio::spawn(async move { host.session(&url).await });
        timeout(Duration::from_secs(10), async {
            let token = loop {
                if let Some(token) = store.first_device("alice", "work", pin).await {
                    break token_of(&token);
                }
                sleep(Duration::from_millis(10)).await;
            };
            assert_eq!(token["origin"], "http://localhost:43117");
            assert_eq!(token["key"], pin);
            assert_eq!(token["pairing"], VERSION);
            // A misrouted request must not even rotate the live invitation.
            assert!(store.first_device("bob", "work", pin).await.is_none());
            assert!(store.first_device("alice", "home", pin).await.is_none());
            assert!(
                store
                    .first_device("alice", "work", "unknown")
                    .await
                    .is_none()
            );
            let mut device = Endpoint::new(b"test device").unwrap();
            let request = registration::request(&token, &mut device, true);
            store.append(id, Direction::Inbox, &request).unwrap();
            let welcome = loop {
                let (mut entries, _) = store.read(id, Direction::Outbox, 0, 1).unwrap();
                if let Some(row) = entries.pop() {
                    break row.sealed;
                }
                sleep(Duration::from_millis(10)).await;
            };
            join(&mut device, &token, &welcome);
            assert!(store.first_device("alice", "work", pin).await.is_none());
        })
        .await
        .expect("first pairing on the loopback door");
        session.abort();
        listener.abort();
    }

    // Reopening the directory waits for the first machine's tasks to let go of it.
    #[tokio::test(flavor = "multi_thread")]
    async fn consumed_secret_cannot_enroll_another_device_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let invite = token(dir.path());
        let mut device = Endpoint::new(b"test device").unwrap();
        let message = registration::request(&invite, &mut device, true);
        {
            let machine = machine(dir.path());
            let (inbox, posted) = inbox(&machine);
            inbox.keep(1, message.clone()).await.unwrap();
            let welcome = outbox(&posted, 1).await.remove(0);
            join(&mut device, &invite, &welcome);
        }

        let machine = machine(dir.path());
        let (inbox, posted) = inbox(&machine);
        let mut other = Endpoint::new(b"test device").unwrap();
        let fresh_message = registration::request(&invite, &mut other, true);
        for (offset, bytes) in [(2, &message), (3, &fresh_message)] {
            assert_eq!(inbox.keep(offset, bytes.clone()).await.unwrap(), offset);
        }
        assert!(issue(dir.path(), "work", "test machine", "http://localhost:43117").is_err());
        let raw = Connection::open(dir.path().join("mls.db")).unwrap();
        let cred: Vec<u8> = raw
            .query_row(
                "SELECT credential FROM pairing WHERE secret IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let cred: Enrolled = serde_json::from_slice(&cred).unwrap();
        assert_eq!(cred.credential_id.as_slice(), b"test-ES256-key");
        let hello = device.seal(b"hello").unwrap();
        device.acknowledge(&hello).unwrap();
        assert_eq!(inbox.keep(4, hello).await.unwrap(), 4);
        // Neither refused registration posted anything: the reply is the first.
        let reply = outbox(&posted, 1).await.remove(0);
        assert_eq!(device.open(&reply).unwrap(), b"hello");
    }

    #[tokio::test]
    async fn pairing_requires_user_verification_to_admit_a_device() {
        let dir = tempfile::tempdir().unwrap();
        let invite = token(dir.path());
        let machine = machine(dir.path());
        let (inbox, posted) = inbox(&machine);
        let mut device = Endpoint::new(b"test device").unwrap();
        // Same secret and challenge binding. Presence alone cannot grant access.
        let message = registration::with_verification(&invite, &mut device, true, false);
        assert_eq!(inbox.keep(1, message).await.unwrap(), 1);
        let principal = plexus_mls::principal(&device.signature_key());
        let raw = Connection::open(dir.path().join("mls.db")).unwrap();
        let writable = || {
            raw.query_row(
                "SELECT NOT watch_only FROM devices WHERE principal=?1",
                [&principal],
                |r| r.get::<_, bool>(0),
            )
            .optional()
            .unwrap()
        };
        assert_eq!(writable(), None);

        let verified = registration::request(&invite, &mut device, true);
        assert_eq!(inbox.keep(2, verified).await.unwrap(), 2);
        let welcome = outbox(&posted, 1).await.remove(0);
        join(&mut device, &invite, &welcome);
        assert_eq!(writable(), Some(true));
    }

    #[tokio::test]
    async fn expired_secret_and_wrong_registration_challenge_pair_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let invite = token(dir.path());
        let machine = machine(dir.path());
        let (inbox, posted) = inbox(&machine);
        let mut device = Endpoint::new(b"test device").unwrap();
        let raw = Connection::open(dir.path().join("mls.db")).unwrap();
        let state = || {
            raw.query_row("SELECT endpoint,credential FROM mls, pairing", [], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<Vec<u8>>>(1)?))
            })
            .unwrap()
        };
        let before = state();
        let bad = registration::request(&invite, &mut device, false);
        assert_eq!(inbox.keep(1, bad).await.unwrap(), 1);
        assert_eq!(state(), before);
        let good = registration::request(&invite, &mut device, true);
        raw.execute("UPDATE pairing SET expires=?1", [store::now()])
            .unwrap();
        assert_eq!(inbox.keep(2, good).await.unwrap(), 2);
        assert_eq!(state(), before);
        assert!(machine.state().members().is_err(), "no group was made");
        assert!(
            raw.query_row("SELECT secret IS NULL FROM pairing", [], |r| r
                .get::<_, bool>(0))
                .unwrap()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(posted.lock().unwrap().is_empty());
    }

    /// The token names the pairing's version, which the page requires.
    #[test]
    fn a_token_names_the_new_pairing_version() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(token(dir.path())["pairing"], VERSION);
    }

    /// PASSKEY-1 › the first pairing on the rule: an earlier page's `RLP1`
    /// is answered with the reload record naming it, and pairs nothing; the
    /// invitation it used still pairs a request of the new version.
    #[tokio::test]
    async fn an_old_version_request_is_answered_with_the_reload_record() {
        let dir = tempfile::tempdir().unwrap();
        let invite = token(dir.path());
        let machine = machine(dir.path());
        let (inbox, posted) = inbox(&machine);
        let mut device = Endpoint::new(b"test device").unwrap();
        let old = registration::old_request(&invite, &mut device);
        assert_eq!(inbox.keep(1, old.clone()).await.unwrap(), 1);
        let reload = outbox(&posted, 1).await.remove(0);
        assert_eq!(reload, [RELOAD, &Sha256::digest(&old)[..]].concat());
        assert!(machine.state().members().is_err(), "no group was made");

        let fresh = registration::request(&invite, &mut device, true);
        assert_eq!(inbox.keep(2, fresh).await.unwrap(), 2);
        let welcome = outbox(&posted, 1).await.remove(0);
        join(&mut device, &invite, &welcome);
        // Once paired, an old request is not answered any more.
        assert_eq!(inbox.keep(3, old).await.unwrap(), 3);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(posted.lock().unwrap().is_empty());
    }

    /// PASSKEY-1 › *the first pairing, confirmed*: started `--confirm`, the
    /// machine shows the fingerprint the page computes, adds nothing until
    /// a `y` is typed, and refuses on anything else.
    #[tokio::test]
    async fn a_confirmed_first_pairing_waits_for_the_keystroke() {
        for (typed, added) in [("n", false), ("y", true)] {
            let dir = tempfile::tempdir().unwrap();
            let invite = token(dir.path());
            let state = store::open(dir.path(), plexus_mls::OPEN_WAIT, false)
                .unwrap()
                .unwrap();
            let confirming = Pairing::default();
            confirming.confirm.store(true, Ordering::SeqCst);
            let machine = Machine::new(state.with_entries(confirming)).unwrap();
            let (inbox, posted) = inbox(&machine);
            let mut device = Endpoint::new(b"test device").unwrap();
            let request = registration::request(&invite, &mut device, true);
            assert_eq!(inbox.keep(1, request).await.unwrap(), 1);
            // Verified and held: nothing added, nothing posted, the secret spent.
            let db = store::connect(dir.path()).unwrap();
            let shown = pending(&db).unwrap().expect("a pairing waits");
            assert_eq!(
                shown,
                fingerprint(&device.signature_key(), &registration::passkey().id)
            );
            assert!(machine.state().members().is_err());
            assert!(posted.lock().unwrap().is_empty());
            // A new invitation drops what waits: the request comes again under it.
            issue(dir.path(), "work", "test machine", "http://localhost:43117").unwrap();
            assert_eq!(pending(&db).unwrap(), None);
            let again = token_of(
                &issue(dir.path(), "work", "test machine", "http://localhost:43117").unwrap(),
            );
            let request = registration::request(&again, &mut device, true);
            assert_eq!(inbox.keep(2, request).await.unwrap(), 2);
            let shown = pending(&db).unwrap().expect("a pairing waits");

            let (keys, lines) = futures::channel::mpsc::unbounded();
            let said = std::sync::Mutex::new(Vec::<String>::new());
            let confirming = confirm(&machine, &db, lines, |line| {
                said.lock().unwrap().push(line.into())
            });
            let typing = async {
                while said.lock().unwrap().is_empty() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                assert!(said.lock().unwrap()[0].contains(&shown));
                assert!(
                    machine.state().members().is_err(),
                    "added before the keystroke"
                );
                keys.unbounded_send(typed.to_owned()).unwrap();
                while said.lock().unwrap().len() < 2 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                keys.close_channel();
            };
            let (ended, ()) = futures::join!(confirming, typing);
            ended.unwrap();
            assert_eq!(machine.state().members().is_ok(), added);
            assert_eq!(pending(&db).unwrap(), None);
            if added {
                let welcome = outbox(&posted, 1).await.remove(0);
                join(&mut device, &again, &welcome);
                let rows: u32 = db
                    .query_row("SELECT count(*) FROM devices", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(rows, 1);
            }
        }
    }
}

#[test]
fn required_attestation_survives_configuration_loss() {
    let db = Connection::open_in_memory().unwrap();
    store::schema(&db).unwrap();
    enforce_policy(&db, false).unwrap();
    enforce_policy(&db, true).unwrap();
    assert!(enforce_policy(&db, false).is_err());
    assert!(
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM local_approval_only)",
            [],
            |r| r.get::<_, bool>(0)
        )
        .unwrap()
    );
}
