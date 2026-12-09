//! One first-device invitation and the enrolled owner's credential live with
//! the group, in `mls.db`. A pairing request (`RLP1…`) and the text API reach
//! the daemon as plexus-mls's `Entries`, inside the transaction that keeps
//! their offset: the Welcome, the spent secret, the device's row and the
//! cursor commit together, and the Welcome is posted in order with the rest.
use crate::store::{self, storage};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use anyhow::{Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use hkdf::Hkdf;
use plexus_mls::{
    Entries, Entry, Keep,
    endpoint::Endpoint,
    rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params},
};
use plexus_transport_mls::wire::Digest;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::{io, path::Path, time::Duration};

// The LMLS host exports only its studio service as a library. Compile its
// actual verifier directly until that crate exports auth::Verifier as well.
#[allow(dead_code)]
mod auth {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../plexus-transport-LTRANSPORT-9/crates/plexus-transport-mls/layers/src/auth.rs"
    ));
}

const TTL_SECONDS: u64 = 300;
const PREFIX: &[u8] = b"RLP1";
/// A running daemon holds the group; an invitation is then written beside it.
const HELD: Duration = Duration::from_millis(100);

fn random() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| anyhow!("system RNG unavailable"))?;
    Ok(bytes)
}

fn aes_key(secret: &[u8], fingerprint: &[u8]) -> [u8; 32] {
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(Some(fingerprint), secret)
        .expand(b"simple-relay/pair/v1", &mut key)
        .expect("32-byte HKDF output");
    key
}

/// Reissuing an unconsumed invitation rotates its secret. Once paired only
/// membership management can change the owner.
pub fn issue(dir: &Path, name: &str, tls_key: &str, origin: &str) -> Result<String> {
    ensure!(
        plexus::ContextKeys::valid_value(name),
        "invalid destination name"
    );
    let verifier = auth::Verifier::new(origin)?;
    // Not running, the daemon holds nothing: the group is opened (or made)
    // here. Running, it holds it, and has already kept its key in `pairing`.
    let held = match store::open(dir, HELD, true) {
        Ok(state) => state,
        Err(e) if e.kind() == io::ErrorKind::TimedOut => None,
        Err(e) => return Err(e.into()),
    };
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
            let state = held.as_ref().ok_or_else(|| {
                anyhow!("a running local relay holds this directory: stop it to pair it first")
            })?;
            (random()?.to_vec(), state.signature_key().to_vec())
        }
    };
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
    let token = serde_json::json!({"name":name,"key":tls_key,"mlsKey":B64.encode(&mls_key),
        "fingerprint":B64.encode(fingerprint),"group":B64.encode(group),"secret":B64.encode(secret),
        "origin":origin,"expires":expires,"hardware":verifier.requires_hardware()});
    tx.commit()?;
    Ok(format!(
        "relay1.{}",
        B64.encode(serde_json::to_vec(&token)?)
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Registration {
    identity: String,
    device_key: String,
    key_package: String,
    credential_id: String,
    public_key_spki: String,
    attestation_object: String,
    #[serde(rename = "clientDataJSON")]
    client_data: String,
}

struct Enrollment {
    credential: Vec<u8>,
    identity: Vec<u8>,
    signing_key: [u8; 32],
}

/// Check the request and invite its device: the group is created with it,
/// and its Welcome is queued in the endpoint (posted in order by plexus-mls).
fn enroll(
    host: &mut Endpoint,
    verifier: &auth::Verifier,
    key: &[u8],
    group: &[u8],
    payload: &[u8],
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
    let fingerprint = Sha256::digest(host.signature_key());
    let package = B64.decode(registration.key_package)?;
    let challenge = Sha256::new()
        .chain_update(fingerprint)
        .chain_update(&package)
        .finalize();
    let credential = verifier.enroll(
        &fingerprint,
        Digest(challenge.into()),
        &B64.decode(registration.credential_id)?,
        &B64.decode(registration.public_key_spki)?,
        B64.decode(registration.attestation_object)?,
        B64.decode(registration.client_data)?,
    )?;
    let identity = B64.decode(registration.identity)?;
    let signing_key: [u8; 32] = B64
        .decode(registration.device_key)?
        .try_into()
        .map_err(|_| anyhow!("device key is not 32 bytes"))?;
    host.invite_destination(group, &identity, &signing_key, &package)?;
    Ok(Enrollment {
        credential: serde_json::to_vec(&credential)?,
        identity,
        signing_key,
    })
}

/// The daemon's part of the inbox: pairing requests and the text API.
pub(crate) struct Pairing;

impl Entries for Pairing {
    /// A malformed or refused entry changes nothing and passes, so a bad
    /// ciphertext cannot wedge later deliveries. A failed local read or write
    /// keeps nothing, and the entry is delivered again.
    fn entry(&self, keep: &mut Keep<'_>, _offset: u64, entry: Entry<'_>) -> io::Result<()> {
        match entry {
            Entry::Sealed(bytes) => match bytes.strip_prefix(PREFIX) {
                Some(payload) => pair(keep, payload),
                None => Ok(()),
            },
            // The text API: what a paired device sealed is sealed back to it.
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

fn pair(keep: &mut Keep<'_>, payload: &[u8]) -> io::Result<()> {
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
    let verifier = auth::Verifier::new(&origin).map_err(io::Error::other)?;
    let Ok(enrollment) = enroll(keep.endpoint(), &verifier, &key, &group, payload) else {
        return Ok(());
    };
    let tx = keep.transaction();
    tx.execute(
        "UPDATE pairing SET credential=?1,secret=NULL",
        [enrollment.credential],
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{inbox, machine, outbox};
    use plexus_mls::rusqlite::Connection;
    use serde_json::Value;

    mod registration {
        include!("../tests/support/registration.rs");
    }

    fn token(dir: &Path) -> Value {
        let text = issue(dir, "work", "test machine", "http://localhost:43117").unwrap();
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
        let cred: webauthn_rs_core::proto::Credential = serde_json::from_slice(&cred).unwrap();
        assert_eq!(cred.cred_id.as_slice(), b"test-ES256-key");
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
}
